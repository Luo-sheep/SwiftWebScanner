from webscan.models import Form, Page, ParamPoint, TargetProfile
from webscan.params import build_param_points


def make_profile():
    return TargetProfile(base_url="http://127.0.0.1:4280/", allowed_hosts=["127.0.0.1"])


def _page(url, forms=()):
    from webscan.models import RequestSpec, ResponseRecord

    return Page(
        url=url,
        response=ResponseRecord(
            status=200, url=url, headers={}, body="", elapsed=0.0,
            request=RequestSpec(method="GET", url=url),
        ),
        links=[],
        forms=list(forms),
    )


def test_query_params():
    page = _page("http://127.0.0.1:4280/vulnerabilities/sqli/?id=1&Submit=Submit")
    points = build_param_points([page], make_profile())
    names = {p.param for p in points}
    assert "id" in names
    assert "submit" not in names  # Submit is a submit button name, skipped


def test_get_form_becomes_query_point():
    form = Form(
        action="http://127.0.0.1:4280/search",
        method="GET",
        fields={"q": "hello"},
        hidden={},
        source_url="http://127.0.0.1:4280/",
    )
    points = build_param_points([_page("http://127.0.0.1:4280/", [form])], make_profile())
    assert len(points) == 1
    assert points[0].location == "query"
    req = points[0].build_request("payload")
    assert req.params == {"q": "payload"}


def test_post_form_carries_hidden_field():
    form = Form(
        action="http://127.0.0.1:4280/login",
        method="POST",
        fields={"username": "admin"},
        hidden={"csrf": "token123"},
        source_url="http://127.0.0.1:4280/",
    )
    points = build_param_points([_page("http://127.0.0.1:4280/", [form])], make_profile())
    assert len(points) == 1
    point = points[0]
    assert point.location == "form"
    req = point.build_request("evil'")
    assert req.method == "POST"
    assert req.data == {"username": "evil'", "csrf": "token123"}
