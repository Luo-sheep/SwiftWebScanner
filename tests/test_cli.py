import json

from webscan import cli


def _write_profile(tmp_path, base_url):
    profile = {
        "base_url": base_url,
        "allowed_hosts": ["127.0.0.1"],
        "allowed_schemes": ["http"],
        "max_depth": 2,
        "max_pages": 50,
        "max_requests": 1000,
        "rate_per_sec": 0,
        "timeout": 5,
        "rules": ["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"],
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    return str(path)


def test_scan_end_to_end(base_url, tmp_path):
    out_dir = tmp_path / "reports"
    code = cli.main(["scan", "--profile", _write_profile(tmp_path, base_url), "--out", str(out_dir)])
    assert code == 0

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    findings = report["findings"]

    types = {f["vuln_type"] for f in findings}
    assert "sql_injection" in types
    assert "xss" in types
    assert "security_misconfiguration" in types

    # "no_signal" results are not reported; only suspected / undetermined remain
    assert all(f["verdict"] in ("suspected", "undetermined") for f in findings)
    assert report["stats"]["no_signal"] >= 0

    assert (out_dir / "report.html").exists()
    assert (out_dir / "report.md").exists()
    assert (out_dir / "audit.jsonl").exists()

    # HTML renders offline (no external scripts/stylesheets) and Markdown is non-empty
    html = (out_dir / "report.html").read_text(encoding="utf-8")
    head = html.split("</head>")[0]
    assert "<script" not in head and "<link" not in head
    md = (out_dir / "report.md").read_text(encoding="utf-8")
    assert "webscan 扫描报告" in md

    # audit log is JSONL and carries no raw credentials
    audit_lines = (out_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert audit_lines
    for line in audit_lines:
        assert "REPLACE_WITH" not in line


def test_dry_run_lists_params(base_url, tmp_path, capsys):
    code = cli.main(["scan", "--profile", _write_profile(tmp_path, base_url), "--dry-run"])
    assert code == 0
    out = capsys.readouterr().out
    assert "parameters found" in out


def test_rejects_external_host(base_url, tmp_path):
    code = cli.main(
        ["scan", "--profile", _write_profile(tmp_path, base_url), "--url", "http://evil.example/"]
    )
    assert code == 3
