from webscan.audit import collect_audit, redact_url


def test_redact_url_masks_sensitive_params():
    url = "http://127.0.0.1:4280/app?PHPSESSID=abc123&id=1&api_key=secret9"
    out = redact_url(url)
    assert "abc123" not in out
    assert "secret9" not in out
    assert "id=1" in out


def test_redact_url_keeps_clean_url_unchanged():
    url = "http://127.0.0.1:4280/search?q=hello"
    assert redact_url(url) == url


def test_collect_audit_builds_request_and_finding_lines():
    trace = [
        {
            "timestamp": "2026-01-01T00:00:00+08:00",
            "method": "GET",
            "url": "http://127.0.0.1:4280/app?token=sekret",
            "rule_id": "SQLI-01",
            "status_code": 200,
            "elapsed_ms": 12.5,
            "verdict": "suspected",
        }
    ]
    findings = [
        {
            "created_at": "2026-01-01T00:00:01+08:00",
            "method": "GET",
            "url": "http://127.0.0.1:4280/app?token=sekret",
            "rule_id": "SQLI-01",
            "verdict": "suspected",
            "rounds": [{"status": 200}],
        }
    ]
    lines = collect_audit(trace, findings)
    assert len(lines) == 2
    assert lines[0]["kind"] == "request"
    assert lines[0]["verdict"] == "suspected"
    assert "sekret" not in lines[0]["url"]
    assert lines[1]["kind"] == "finding"
    assert lines[1]["status_code"] == 200
    assert "sekret" not in lines[1]["url"]
