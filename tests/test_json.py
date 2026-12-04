from webscan.engine import _authenticate
from webscan.http import HttpClient
from webscan.models import JsonPoint, TargetProfile
from webscan.params import build_json_points
from webscan.rules import get_rule
from webscan.rules.base import ScanContext


def _profile(base_url, **overrides):
    params = dict(
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        max_requests=1000,
        rate_per_sec=0,
        timeout=5,
        rules=["HDR-01", "SQLI-01", "SQLI-02", "SQLI-03", "XSS-01", "XSS-02", "SSRF-01", "CSRF-01", "FILE-01"],
    )
    params.update(overrides)
    return TargetProfile(**params)


def test_build_json_points_from_profile(base_url):
    profile = _profile(
        base_url,
        api_endpoints=[
            {"method": "POST", "path": "/api/sqli_login",
             "json": {"username": "student", "password": "x"}, "field": "username"},
        ],
    )
    points = build_json_points(profile)
    assert len(points) == 1
    assert points[0].method == "POST"
    assert points[0].param == "username"
    assert points[0].location == "json"
    assert points[0].url == base_url + "/api/sqli_login"


def test_json_point_build_request(base_url):
    point = JsonPoint(
        method="POST", url=base_url + "/api/sqli_login",
        param="username", json_template={"username": "student", "password": "x"},
        original_value="student",
    )
    req = point.build_request("'")
    assert req.method == "POST"
    assert req.json == {"username": "'", "password": "x"}


def test_sqli_error_on_json_point(base_url):
    profile = _profile(base_url)
    http = HttpClient(profile)
    point = JsonPoint(
        method="POST", url=base_url + "/api/sqli_login",
        param="username", json_template={"username": "student", "password": "x"},
        original_value="student",
    )
    findings = get_rule("SQLI-01").detect(ScanContext(profile=profile, http=http, point=point))
    assert findings[0].verdict == "suspected"
    assert findings[0].location == "json"


def test_authenticate_injects_bearer_token(base_url):
    profile = _profile(
        base_url,
        auth={
            "login_method": "POST",
            "login_path": "/api/login",
            "login_json": {"username": "student", "password": "x"},
            "token_field": "token",
            "header_prefix": "Bearer",
        },
    )
    http = HttpClient(profile)
    _authenticate(http, profile)
    assert http._default_headers["Authorization"] == "Bearer test-token-123"


def test_sqli_auth_bypass_on_json_point(base_url):
    profile = _profile(base_url)
    http = HttpClient(profile)
    point = JsonPoint(
        method="POST", url=base_url + "/api/sqli_bypass_login",
        param="username", json_template={"username": "student", "password": "x"},
        original_value="student",
    )
    findings = get_rule("SQLI-04").detect(ScanContext(profile=profile, http=http, point=point))
    assert findings[0].verdict == "suspected"
    assert findings[0].rule_id == "SQLI-04"
    assert findings[0].location == "json"
