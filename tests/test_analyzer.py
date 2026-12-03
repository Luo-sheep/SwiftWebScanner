from webscan.analyzer import (
    classify_boolean,
    is_login_response,
    is_stable,
    normalize_body,
    similarity,
)
from webscan.models import RequestSpec, ResponseRecord, Verdict


def resp(body, status=200, headers=None):
    return ResponseRecord(
        status=status,
        url="http://127.0.0.1:4280/",
        headers=headers or {},
        body=body,
        elapsed=0.0,
        request=RequestSpec(method="GET", url="http://127.0.0.1:4280/"),
    )


def test_normalize_body_removes_tokens():
    body = '<input name="user_token" value="a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"> hello'
    out = normalize_body(body)
    # the dynamic *value* is removed; the constant attribute name may remain
    assert "a1b2c3d4e5f6" not in out
    assert "a7b8c9d0e1f2" not in out


def test_normalize_body_strips_payload_echo():
    body = "result: <p>1' AND '1'='1</p>"
    out = normalize_body(body, payload="1' AND '1'='1")
    assert "1' AND '1'='1" not in out


def test_similarity_identical():
    assert similarity("abc", "abc") == 1.0


def test_is_stable():
    assert is_stable([resp("<html>a</html>"), resp("<html>a</html>")]) is True
    assert is_stable([resp("<html>a</html>"), resp("<html>totally different</html>")]) is False


def test_classify_boolean_suspected():
    baseline = [resp("User ID exists"), resp("User ID exists")]
    true = [resp("User ID exists"), resp("User ID exists")]
    false = [resp("No results"), resp("No results")]
    verdict, _, _ = classify_boolean(
        baseline, true, false, true_value="x", false_value="y"
    )
    assert verdict is Verdict.SUSPECTED


def test_classify_boolean_no_signal_when_true_differs():
    baseline = [resp("A"), resp("A")]
    true = [resp("B"), resp("B")]
    false = [resp("A"), resp("A")]
    verdict, _, _ = classify_boolean(
        baseline, true, false, true_value="x", false_value="y"
    )
    assert verdict is Verdict.NO_SIGNAL


def test_classify_boolean_undetermined_on_login():
    baseline = [
        resp("", status=302, headers={"location": "/login.php"}),
        resp("", status=302, headers={"location": "/login.php"}),
    ]
    verdict, _, _ = classify_boolean(
        baseline, [], [], true_value="x", false_value="y"
    )
    assert verdict is Verdict.UNDETERMINED


def test_is_login_response_by_redirect_location():
    assert is_login_response(resp("", status=302, headers={"location": "/login.php"}))


def test_is_login_response_by_form_structure():
    body = "<form action='/auth/login' method='post'>" \
           "<input type='password' name='pass'></form>"
    assert is_login_response(resp(body, status=200))


def test_is_login_response_not_triggered_by_mention_or_403():
    # a 403 alone is no longer "login"; neither is a page that merely mentions it
    assert is_login_response(resp("", status=403)) is False
    assert is_login_response(resp("please login later", status=200)) is False


def test_classify_boolean_uses_status_diff():
    baseline = [resp("A"), resp("A")]
    true = [resp("A"), resp("A")]
    false = [resp("A", status=500), resp("A", status=500)]
    verdict, _, evidence = classify_boolean(
        baseline, true, false, true_value="x", false_value="y"
    )
    assert verdict is Verdict.SUSPECTED
    assert all(not c["status_match"] for c in evidence["false"])
