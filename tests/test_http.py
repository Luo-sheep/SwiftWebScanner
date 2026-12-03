import pytest

import requests

from webscan.http import HttpClient, HttpError
from webscan.models import RequestSpec, TargetProfile


class _Elapsed:
    def total_seconds(self):
        return 0.001


class FakeResponse:
    def __init__(self, status=200, body="ok", url="http://x/", headers=None):
        self.status_code = status
        self.text = body
        self.url = url
        self.headers = headers or {}
        self.elapsed = _Elapsed()


class _Cookies:
    def set(self, name, value):
        pass


class FakeSession:
    def __init__(self, responses):
        self.cookies = _Cookies()
        self._responses = list(responses)
        self.calls = []

    def request(self, **kwargs):
        self.calls.append(kwargs)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _profile():
    return TargetProfile(
        base_url="http://127.0.0.1:4280/",
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        max_requests=100,
        rate_per_sec=0,
        timeout=5,
    )


def test_disallowed_method_is_blocked():
    http = HttpClient(_profile(), session=FakeSession([]))
    with pytest.raises(HttpError):
        http.request(RequestSpec(method="PUT", url="http://127.0.0.1:4280/"))


def test_retry_after_connection_error():
    session = FakeSession(
        [requests.ConnectionError("boom"), FakeResponse(status=200, body="ok")]
    )
    http = HttpClient(_profile(), session=session)
    response = http.request(
        RequestSpec(method="GET", url="http://127.0.0.1:4280/app")
    )
    assert response.status == 200
    # one failure + one success = 2 attempts against the shared budget
    assert http.request_count == 2


def test_307_redirect_preserves_method_and_body():
    session = FakeSession(
        [
            FakeResponse(status=307, url="http://127.0.0.1:4280/a", headers={"Location": "/b"}),
            FakeResponse(status=200, body="moved", url="http://127.0.0.1:4280/b"),
        ]
    )
    http = HttpClient(_profile(), session=session)
    spec = RequestSpec(method="POST", url="http://127.0.0.1:4280/a", data={"id": "1"})
    response = http.request(spec, follow_redirects=True)
    assert response.status == 200
    follow_call = session.calls[1]
    assert follow_call["method"] == "POST"
    assert follow_call["data"] == {"id": "1"}
