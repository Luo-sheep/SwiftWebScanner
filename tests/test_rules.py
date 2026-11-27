from webscan.http import HttpClient
from webscan.models import ParamPoint, RequestSpec
from webscan.rules import SecurityHeadersRule, SqliBooleanRule, SqliErrorRule, XssReflectedRule
from webscan.rules.base import ScanContext


def _point(base_url, path, param="id", original="1", base_query=None, method="GET", location="query", base_form=None):
    return ParamPoint(
        method=method,
        url=base_url + path,
        param=param,
        location=location,
        base_query=base_query if base_query is not None else {param: original},
        base_form=base_form or {},
        original_value=original,
    )


def _ctx(profile, http, point):
    return ScanContext(profile=profile, http=http, point=point)


def test_headers_rule(base_url, profile):
    http = HttpClient(profile)
    response = http.request(RequestSpec(method="GET", url=base_url + "/headers"))
    findings = SecurityHeadersRule().evaluate(response, profile)
    missing = {f.param for f in findings}
    assert "x-frame-options" in missing
    assert "content-security-policy" in missing
    assert all(f.verdict == "suspected" for f in findings)


def test_sqli_error_rule(base_url, profile):
    http = HttpClient(profile)
    rule = SqliErrorRule()
    findings = rule.detect(_ctx(profile, http, _point(base_url, "/sqli_error")))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "SQLI-01"


def test_sqli_boolean_rule(base_url, profile):
    http = HttpClient(profile)
    rule = SqliBooleanRule()
    findings = rule.detect(_ctx(profile, http, _point(base_url, "/sqli_bool")))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "SQLI-02"


def test_sqli_boolean_no_signal_on_safe(base_url, profile):
    http = HttpClient(profile)
    rule = SqliBooleanRule()
    point = _point(base_url, "/safe", param="q", original="hello", base_query={"q": "hello"})
    findings = rule.detect(_ctx(profile, http, point))
    assert findings[0].verdict == "no_signal"


def test_xss_rule(base_url, profile):
    http = HttpClient(profile)
    rule = XssReflectedRule()
    point = _point(base_url, "/xss", param="q", original="hello", base_query={"q": "hello"})
    findings = rule.detect(_ctx(profile, http, point))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "XSS-01"


def test_xss_rule_no_signal_when_escaped(base_url, profile):
    http = HttpClient(profile)
    rule = XssReflectedRule()
    point = _point(base_url, "/safe", param="q", original="hello", base_query={"q": "hello"})
    findings = rule.detect(_ctx(profile, http, point))
    assert findings[0].verdict == "no_signal"


def test_active_rule_undetermined_on_login_redirect(base_url, profile):
    http = HttpClient(profile)
    rule = SqliErrorRule()
    point = _point(base_url, "/protected", param="id", original="1", base_query={"id": "1"})
    findings = rule.detect(_ctx(profile, http, point))
    assert findings[0].verdict == "undetermined"
