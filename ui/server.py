"""webscan 独立轻量级 Web 演示控制台后端（仅标准库，绑定 127.0.0.1）。

运行：
    python scanner/ui/server.py --port 8765
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import uuid
from collections import OrderedDict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

SCANNER_ROOT = Path(__file__).resolve().parent.parent
if str(SCANNER_ROOT) not in sys.path:
    sys.path.insert(0, str(SCANNER_ROOT))

from webscan.config import ConfigError, load_profile
from webscan.engine import plan_scan, run_scan
from webscan.http import HttpError
from webscan.models import ScanResult, TargetProfile
from webscan.params import build_json_points
from webscan.report.html_report import render_html
from webscan.report.markdown_report import render_markdown
from webscan.ruleconfig import load_rule_configs
from webscan.scope import ScopeError, validate_base

WEB_DIR = Path(__file__).resolve().parent / "web"
PROFILES_DIR = SCANNER_ROOT / "profiles"
REPORTS_DIR = SCANNER_ROOT / "reports"

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
REMOTE_SCAN_DEFAULT_RATE = 5.0
AUTHORIZED_TARGETS_FILE = SCANNER_ROOT / "authorized_targets.json"
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_MAX_LIVE_SCANS = 20
_LIVE_SCANS: OrderedDict[str, ScanResult] = OrderedDict()
_LIVE_LOCK = threading.Lock()


class ValidationError(ValueError):
    """Raised when user-supplied scan parameters fail safety or schema checks."""


def _store_live_scan(result: ScanResult) -> str:
    scan_id = uuid.uuid4().hex[:10]
    with _LIVE_LOCK:
        _LIVE_SCANS[scan_id] = result
        while len(_LIVE_SCANS) > _MAX_LIVE_SCANS:
            _LIVE_SCANS.popitem(last=False)
    return scan_id


def _get_live_scan(scan_id: str) -> ScanResult | None:
    with _LIVE_LOCK:
        return _LIVE_SCANS.get(scan_id)


def _parse_cookies(raw: Any) -> dict[str, str]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return {str(k).strip(): str(v).strip() for k, v in raw.items() if str(k).strip()}
    cookies: dict[str, str] = {}
    for chunk in str(raw).split(";"):
        part = chunk.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            k = k.strip()
            if k:
                cookies[k] = v.strip()
    return cookies


def _load_authorized_targets() -> list[dict[str, Any]]:
    """Candidate list of authorized targets, shown in the UI as quick chips."""
    try:
        data = json.loads(AUTHORIZED_TARGETS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [t for t in data if isinstance(t, dict)]
    except (OSError, json.JSONDecodeError):
        pass
    return []


def _build_profile(payload: dict[str, Any]) -> TargetProfile:
    base_url = str(payload.get("base_url") or "").strip()
    if not base_url:
        raise ValidationError("请输入目标 URL（例如 http://127.0.0.1:4280）")

    parsed = urlparse(base_url)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not hostname:
        raise ValidationError("目标 URL 必须是 http/https 且包含主机名")

    is_local = hostname in LOCAL_HOSTS
    if not is_local:
        allowed_hosts = payload.get("allowed_hosts")
        confirmed = payload.get("confirm_authorized") is True
        declared = (
            isinstance(allowed_hosts, list)
            and all(isinstance(h, str) for h in allowed_hosts)
            and hostname in allowed_hosts
        )
        if not (confirmed and declared):
            raise ValidationError(
                "远程靶机需显式授权：请在 allowed_hosts 中声明该主机，"
                "并勾选「我拥有该目标且已获授权」后再发起扫描"
            )

    try:
        max_depth = max(0, min(5, int(payload.get("max_depth", 2))))
        raw_rate = payload.get("rate_per_sec")
        if raw_rate is None and not is_local:
            raw_rate = REMOTE_SCAN_DEFAULT_RATE
        rate_per_sec = max(0.0, min(100.0, float(raw_rate if raw_rate is not None else 5.0)))
        max_requests = max(1, min(10000, int(payload.get("max_requests", 500))))
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"扫描数值参数无效：{exc}") from exc

    enabled_rules = [c.rule_id for c in load_rule_configs() if c.enabled]
    raw_rules = payload.get("rules")
    if isinstance(raw_rules, list) and raw_rules:
        rules = [str(r).strip() for r in raw_rules if str(r).strip()]
    else:
        rules = enabled_rules

    profile = TargetProfile(
        base_url=base_url,
        allowed_hosts=[hostname],
        allowed_schemes=[scheme],
        allowed_paths=["/"],
        max_depth=max_depth,
        rate_per_sec=rate_per_sec,
        max_requests=max_requests,
        cookies=_parse_cookies(payload.get("cookies")),
        rules=rules,
    )
    try:
        validate_base(profile)
    except (ConfigError, ScopeError) as exc:
        raise ValidationError(str(exc)) from exc
    return profile


def _is_safe_report_name(name: str) -> bool:
    if not name or "/" in name or "\\" in name or ".." in name:
        return False
    return True


def _load_saved_report(name: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if not _is_safe_report_name(name):
        raise ValidationError("非法的报告名称")
    report_dir = (REPORTS_DIR / name).resolve()
    if report_dir.parent != REPORTS_DIR.resolve() or not report_dir.is_dir():
        raise FileNotFoundError(f"未找到报告：{name}")
    report_path = report_dir / "report.json"
    if not report_path.is_file():
        raise FileNotFoundError(f"报告缺少 report.json：{name}")

    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    audit_entries: list[dict[str, Any]] = []
    audit_path = report_dir / "audit.jsonl"
    if audit_path.is_file():
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    audit_entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    return report_data, audit_entries


def _list_meta() -> dict[str, Any]:
    rules = [
        {
            "rule_id": c.rule_id,
            "name": c.name,
            "kind": c.kind,
            "severity": c.severity,
            "enabled": c.enabled,
            "description": c.description,
        }
        for c in load_rule_configs()
    ]

    profiles = []
    if PROFILES_DIR.is_dir():
        for path in sorted(PROFILES_DIR.glob("*.json")):
            try:
                p = load_profile(str(path))
                profiles.append(
                    {
                        "name": path.name,
                        "base_url": p.base_url,
                        "max_depth": p.max_depth,
                        "rate_per_sec": p.rate_per_sec,
                        "max_requests": p.max_requests,
                        "rules": p.rules,
                    }
                )
            except Exception:
                continue

    reports = []
    if REPORTS_DIR.is_dir():
        for entry in sorted(REPORTS_DIR.iterdir()):
            report_file = entry / "report.json"
            if entry.is_dir() and report_file.is_file():
                try:
                    data = json.loads(report_file.read_text(encoding="utf-8"))
                    reports.append(
                        {
                            "name": entry.name,
                            "target": data.get("target", ""),
                            "status": data.get("status", ""),
                            "started_at": data.get("started_at", ""),
                            "stats": data.get("stats", {}),
                        }
                    )
                except Exception:
                    continue

    return {"rules": rules, "profiles": profiles, "reports": reports,
            "authorized_targets": _load_authorized_targets()}


def _scan_result_from_dict(data: dict[str, Any]) -> ScanResult:
    return ScanResult(
        tool=data.get("tool", {"name": "webscan", "version": "0.1.0"}),
        target=data.get("target", ""),
        started_at=data.get("started_at", ""),
        finished_at=data.get("finished_at", ""),
        status=data.get("status", "completed"),
        stats=data.get("stats", {}),
        findings=data.get("findings", []),
        rule_summary=data.get("rule_summary", []),
    )


class WebScanUIHandler(BaseHTTPRequestHandler):
    server_version = "webscan-ui/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8")

    def _read_json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValidationError("Invalid Content-Length") from exc
        if length <= 0 or length > 1024 * 1024:
            raise ValidationError("请求体为空或超出限制")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"JSON 解析失败：{exc}") from exc
        if not isinstance(data, dict):
            raise ValidationError("请求体必须是 JSON 对象")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path

        if path in STATIC_FILES:
            filename, ctype = STATIC_FILES[path]
            file_path = WEB_DIR / filename
            if not file_path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Missing {filename}"})
                return
            self._send_bytes(HTTPStatus.OK, file_path.read_bytes(), ctype)
            return

        if path == "/api/meta":
            self._send_json(HTTPStatus.OK, _list_meta())
            return

        if path.startswith("/api/reports/"):
            name = path[len("/api/reports/") :]
            try:
                report_data, audit = _load_saved_report(name)
            except ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return
            self._send_json(
                HTTPStatus.OK,
                {"source": f"report:{name}", "report": report_data, "audit": audit},
            )
            return

        if path == "/api/export":
            qs = parse_qs(parsed.query)
            source = (qs.get("source") or [""])[0]
            fmt = (qs.get("fmt") or ["json"])[0].lower()
            self._handle_export(source, fmt)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _handle_export(self, source: str, fmt: str) -> None:
        if fmt not in {"json", "html", "md"}:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "不支持的导出格式"})
            return

        ext_map = {
            "json": ("application/json; charset=utf-8", "json"),
            "html": ("text/html; charset=utf-8", "html"),
            "md": ("text/markdown; charset=utf-8", "md"),
        }
        ctype, ext = ext_map[fmt]

        if source.startswith("live:"):
            scan_id = source[len("live:") :]
            result = _get_live_scan(scan_id)
            if result is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "实时扫描结果已过期或不存在"})
                return
            if fmt == "json":
                content = json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
            elif fmt == "html":
                content = render_html(result)
            else:
                content = render_markdown(result)
        elif source.startswith("report:"):
            name = source[len("report:") :]
            try:
                report_data, _ = _load_saved_report(name)
            except ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            file_map = {"json": "report.json", "html": "report.html", "md": "report.md"}
            saved_file = REPORTS_DIR / name / file_map[fmt]
            if saved_file.is_file():
                content = saved_file.read_text(encoding="utf-8")
            else:
                result = _scan_result_from_dict(report_data)
                if fmt == "json":
                    content = json.dumps(result.to_dict(), ensure_ascii=False, indent=2)
                elif fmt == "html":
                    content = render_html(result)
                else:
                    content = render_markdown(result)
        else:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "请指定有效的导出数据源"})
            return

        self._send_bytes(
            HTTPStatus.OK,
            content.encode("utf-8"),
            ctype,
            {"Content-Disposition": f'attachment; filename="webscan-report.{ext}"'},
        )

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path not in {"/api/plan", "/api/scan"}:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        try:
            payload = self._read_json_body()
            profile = _build_profile(payload)
        except ValidationError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/plan":
            try:
                http, pages, points, upload_points = plan_scan(profile)
                json_points = build_json_points(profile)
            except (HttpError, ConfigError, ScopeError) as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"目标不可达或规划失败：{exc}"})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "target": profile.base_url,
                    "rules": profile.rules,
                    "requests": http.request_count,
                    "pages": [
                        {
                            "url": p.url,
                            "status": p.response.status,
                            "forms": len(p.forms),
                            "links": len(p.links),
                        }
                        for p in pages
                    ],
                    "points": [
                        {
                            "method": pt.method,
                            "location": pt.location,
                            "param": pt.param,
                            "url": pt.url,
                        }
                        for pt in points
                    ],
                    "upload_points": [
                        {
                            "method": up.method,
                            "field": up.field,
                            "url": up.url,
                        }
                        for up in upload_points
                    ],
                    "json_points": [
                        {
                            "method": jp.method,
                            "location": jp.location,
                            "param": jp.param,
                            "url": jp.url,
                        }
                        for jp in json_points
                    ],
                },
            )
            return

        # POST /api/scan
        try:
            result = run_scan(profile)
        except (HttpError, ConfigError, ScopeError) as exc:
            self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"目标不可达或扫描失败：{exc}"})
            return

        scan_id = _store_live_scan(result)
        self._send_json(
            HTTPStatus.OK,
            {
                "source": f"live:{scan_id}",
                "report": result.to_dict(),
                "audit": result.audit,
            },
        )


def create_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), WebScanUIHandler)


def _start_demo_target(port: int):
    if port <= 0:
        return None
    try:
        from tests.mock_server import make_server

        demo_srv = make_server(port=port)
    except OSError as exc:
        print(f"提示：演示靶场端口 {port} 启动跳过（{exc}）", flush=True)
        return None
    thread = threading.Thread(target=demo_srv.serve_forever, daemon=True)
    thread.start()
    print(f"内置演示靶场已启动: http://127.0.0.1:{demo_srv.server_address[1]}/", flush=True)
    return demo_srv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="webscan Web 演示控制台")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=8765, help="监听端口（默认 8765）")
    parser.add_argument(
        "--demo-port",
        type=int,
        default=8766,
        help="内置演示靶场端口（默认 8766，设为 0 关闭）",
    )
    args = parser.parse_args(argv)

    demo_srv = _start_demo_target(args.demo_port)
    server = create_server(host=args.host, port=args.port)
    actual_port = server.server_address[1]
    print(f"webscan Web UI 已启动: http://{args.host}:{actual_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if demo_srv is not None:
            demo_srv.shutdown()
            demo_srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
