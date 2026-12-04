"""Quantified benchmark for the course report.

Run from the scanner directory:

    .venv/bin/python scripts/benchmark.py

Measures, against the local mock target:
  1. a full scan (requests, wall time, per-request latency, verdict mix);
  2. rate-limit effect (0 req/s vs 10 req/s);
  3. request-budget circuit breaker;
  4. retry behaviour (one ConnectionError then success).

Output is printed as tables that can be pasted into docs/quantitative_results.md.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

SCANNER_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCANNER_ROOT))

from tests.mock_server import make_server  # noqa: E402

from webscan.engine import run_scan  # noqa: E402
from webscan.models import TargetProfile  # noqa: E402


def _profile(base_url, **overrides) -> TargetProfile:
    params = dict(
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        max_depth=2,
        max_pages=50,
        max_requests=1000,
        rate_per_sec=0,
        timeout=5,
        rules=["HDR-01", "CSRF-01", "SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04", "XSS-01", "XSS-02", "SSRF-01", "FILE-01", "IDOR-01", "RATE-01"],
    )
    params.update(overrides)
    return TargetProfile(**params)


def _server(base_url_holder):
    server = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url_holder["url"] = f"http://127.0.0.1:{server.server_address[1]}"
    return server


def full_scan(base_url):
    started = time.perf_counter()
    result = run_scan(_profile(base_url))
    elapsed = time.perf_counter() - started
    requests = result.stats["requests"]
    return {
        "requests": requests,
        "elapsed": elapsed,
        "avg_ms": elapsed * 1000 / requests if requests else 0,
        "findings": result.stats["findings"],
        "no_signal": result.stats["no_signal"],
        "verdicts": {f["verdict"] for f in result.findings},
    }


def rate_comparison(base_url):
    results = {}
    for rate in (0, 10):
        started = time.perf_counter()
        run_scan(_profile(base_url, rate_per_sec=rate))
        results[rate] = time.perf_counter() - started
    return results


def budget_breaker(base_url):
    result = run_scan(_profile(base_url, max_requests=1))
    return {
        "status": result.status,
        "requests": result.stats["requests"],
        "pages": result.stats["pages"],
    }


def retry_check():
    import requests as _requests
    from webscan.http import HttpClient
    from webscan.models import RequestSpec

    class Elapsed:
        def total_seconds(self):
            return 0.001

    class Resp:
        def __init__(self):
            self.status_code = 200
            self.text = "ok"
            self.url = "http://x/"
            self.headers = {}
            self.elapsed = Elapsed()

    class Cookies:
        def set(self, name, value):
            pass

    class Session:
        def __init__(self):
            self.cookies = Cookies()
            self.items = [_requests.ConnectionError("boom"), Resp()]

        def request(self, **kwargs):
            item = self.items.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    http = HttpClient(_profile("http://127.0.0.1:4280"), session=Session())
    response = http.request(RequestSpec(method="GET", url="http://127.0.0.1:4280/app"))
    return {"status": response.status, "requests": http.request_count}


def main() -> int:
    holder: dict = {}
    server = _server(holder)
    base_url = holder["url"]

    print("== 1. 完整扫描（本地 Mock 靶场） ==")
    full = full_scan(base_url)
    print(f"  总请求数        {full['requests']}")
    print(f"  总耗时          {full['elapsed']:.2f}s")
    print(f"  平均单请求响应  {full['avg_ms']:.1f}ms")
    print(f"  发现项          {full['findings']}")
    print(f"  已测未命中      {full['no_signal']}")
    print(f"  判定状态集合    {sorted(full['verdicts'])}")
    print()

    print("== 2. 限速对比（同一目标，串行） ==")
    rates = rate_comparison(base_url)
    for rate, elapsed in rates.items():
        print(f"  rate_per_sec={rate:>2}  总耗时 {elapsed:.2f}s")
    print()

    print("== 3. 预算熔断（max_requests=1） ==")
    budget = budget_breaker(base_url)
    print(f"  status={budget['status']}  requests={budget['requests']}  pages={budget['pages']}")
    print()

    print("== 4. 异常重试（1 次 ConnectionError 后成功） ==")
    retry = retry_check()
    print(f"  最终状态={retry['status']}  实际请求次数={retry['requests']}（应为 2）")
    print()

    server.shutdown()
    server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
