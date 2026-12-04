"""Tests for the standalone webscan Web UI server (scanner/ui/server.py)."""

from __future__ import annotations

import threading

import pytest
import requests

from ui.server import create_server


@pytest.fixture()
def ui_url():
    server = create_server(host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def test_serves_static_index_and_assets(ui_url):
    res = requests.get(f"{ui_url}/", timeout=5)
    assert res.status_code == 200
    assert "webscan" in res.text

    css = requests.get(f"{ui_url}/style.css", timeout=5)
    assert css.status_code == 200
    assert "text/css" in css.headers["Content-Type"]

    js = requests.get(f"{ui_url}/app.js", timeout=5)
    assert js.status_code == 200


def test_meta_and_saved_report_loading(ui_url):
    meta = requests.get(f"{ui_url}/api/meta", timeout=5).json()
    assert len(meta["rules"]) == 9
    assert any(r["name"] == "demo" for r in meta["reports"])

    demo = requests.get(f"{ui_url}/api/reports/demo", timeout=5)
    assert demo.status_code == 200
    body = demo.json()
    assert body["source"] == "report:demo"
    assert "findings" in body["report"]
    assert isinstance(body["audit"], list)


def test_rejects_path_traversal_on_reports(ui_url):
    res = requests.get(f"{ui_url}/api/reports/..%2F..%2Fetc", timeout=5)
    assert res.status_code in (400, 404)


def test_rejects_external_host_on_plan_and_scan(ui_url):
    for endpoint in ("/api/plan", "/api/scan"):
        res = requests.post(
            f"{ui_url}{endpoint}",
            json={"base_url": "http://example.com"},
            timeout=5,
        )
        assert res.status_code == 400
        assert "127.0.0.1" in res.json()["error"]


def test_live_plan_scan_and_export(ui_url, base_url):
    plan = requests.post(
        f"{ui_url}/api/plan",
        json={"base_url": base_url, "max_depth": 1, "rate_per_sec": 0},
        timeout=10,
    )
    assert plan.status_code == 200
    plan_data = plan.json()
    assert len(plan_data["pages"]) >= 1
    assert "upload_points" in plan_data
    assert len(plan_data["upload_points"]) >= 1

    scan = requests.post(
        f"{ui_url}/api/scan",
        json={"base_url": base_url, "max_depth": 2, "rate_per_sec": 0},
        timeout=20,
    )
    assert scan.status_code == 200
    data = scan.json()
    source = data["source"]
    assert source.startswith("live:")
    assert data["report"]["stats"]["findings"] >= 1
    assert len(data["report"]["rule_summary"]) == 9
    assert {r["category"] for r in data["report"]["rule_summary"]} == {
        "sql_injection",
        "xss",
        "csrf",
        "file_upload",
        "ssrf",
        "security_misconfiguration",
    }
    assert len(data["audit"]) >= 1

    for fmt, expected_ctype in (
        ("json", "application/json"),
        ("html", "text/html"),
        ("md", "text/markdown"),
    ):
        exp = requests.get(
            f"{ui_url}/api/export",
            params={"source": source, "fmt": fmt},
            timeout=5,
        )
        assert exp.status_code == 200
        assert expected_ctype in exp.headers["Content-Type"]
        assert len(exp.text) > 50
