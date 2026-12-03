from webscan.http import HttpClient
from webscan.models import ParamPoint, RequestSpec, UploadPoint
from webscan.rules import get_rule
from webscan.rules.base import ScanContext, UploadContext


def _point(base_url, path, param, original="1", base_query=None, method="GET",
           location="query", base_form=None, source_url=None):
    return ParamPoint(
        method=method,
        url=base_url + path,
        param=param,
        location=location,
        base_query=base_query if base_query is not None else {param: original},
        base_form=base_form or {},
        original_value=original,
        source_url=source_url or "",
    )


def _ctx(profile, http, point):
    return ScanContext(profile=profile, http=http, point=point)


def _upload_point(base_url, path, field="file"):
    return UploadPoint(
        method="POST",
        url=base_url + path,
        field=field,
        base_form={"Submit": "Submit"},
        source_url=base_url + path,
    )


def _uctx(profile, http, upoint):
    return UploadContext(profile=profile, http=http, point=upoint)


# ── CSRF-01 ────────────────────────────────────────────────────────────────

def test_csrf_missing_token(base_url, profile):
    http = HttpClient(profile)
    response = http.request(RequestSpec(method="GET", url=base_url + "/csrf"))
    findings = get_rule("CSRF-01").evaluate(response, profile)
    assert findings
    assert findings[0].rule_id == "CSRF-01"
    assert findings[0].verdict == "suspected"


def test_csrf_with_token_not_flagged(base_url, profile):
    http = HttpClient(profile)
    response = http.request(RequestSpec(method="GET", url=base_url + "/csrf_protected"))
    findings = get_rule("CSRF-01").evaluate(response, profile)
    assert findings == []


# ── SSRF-01 ────────────────────────────────────────────────────────────────

def test_ssrf_canary_hit(base_url, profile):
    http = HttpClient(profile)
    point = _point(base_url, "/ssrf", param="url", original="about:blank",
                   base_query={"url": "about:blank"})
    findings = get_rule("SSRF-01").detect(_ctx(profile, http, point))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "SSRF-01"


def test_ssrf_no_signal_on_safe(base_url, profile):
    http = HttpClient(profile)
    point = _point(base_url, "/safe", param="q", original="hello",
                   base_query={"q": "hello"})
    findings = get_rule("SSRF-01").detect(_ctx(profile, http, point))
    assert findings[0].verdict == "no_signal"


# ── SQLI-03 (time-based) ───────────────────────────────────────────────────

def test_sqli_time_suspected(base_url, profile):
    http = HttpClient(profile)
    point = _point(base_url, "/sqli_time", param="id", original="1",
                   base_query={"id": "1"})
    findings = get_rule("SQLI-03").detect(_ctx(profile, http, point))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "SQLI-03"


def test_sqli_time_no_signal_on_fast(base_url, profile):
    http = HttpClient(profile)
    point = _point(base_url, "/safe", param="q", original="hello",
                   base_query={"q": "hello"})
    findings = get_rule("SQLI-03").detect(_ctx(profile, http, point))
    assert findings[0].verdict == "no_signal"


# ── XSS-02 (stored) ────────────────────────────────────────────────────────

def test_stored_xss_suspected(base_url, profile):
    http = HttpClient(profile)
    point = _point(
        base_url, "/stored_xss", param="comment", original="hello",
        method="POST", location="form",
        base_form={"comment": "hello", "Submit": "Submit"},
        source_url=base_url + "/stored_xss",
    )
    findings = get_rule("XSS-02").detect(_ctx(profile, http, point))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "XSS-02"


def test_stored_xss_skips_query_points(base_url, profile):
    http = HttpClient(profile)
    point = _point(base_url, "/safe", param="q", original="hello",
                   base_query={"q": "hello"})
    findings = get_rule("XSS-02").detect(_ctx(profile, http, point))
    assert findings == []


# ── FILE-01 (upload) ───────────────────────────────────────────────────────

def test_file_upload_accepts_html(base_url, profile):
    http = HttpClient(profile)
    upoint = _upload_point(base_url, "/upload")
    findings = get_rule("FILE-01").detect(_uctx(profile, http, upoint))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "FILE-01"


def test_file_upload_rejects_html(base_url, profile):
    http = HttpClient(profile)
    upoint = _upload_point(base_url, "/upload_safe")
    findings = get_rule("FILE-01").detect(_uctx(profile, http, upoint))
    assert findings[0].verdict == "no_signal"
