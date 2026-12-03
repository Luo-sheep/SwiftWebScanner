"""Response comparison and verdict helpers.

Rules do not decide "vulnerable or not" on a single response; they compare
several responses after normalizing away dynamic content. These helpers keep
that logic in one place so every rule applies the same standard. The comparison
framework combines HTTP status-code differences with local body diffs so a
redirect or a small structural change is not mistaken for a payload reflection.
"""

from __future__ import annotations

import html as html_module
import re
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from .models import ResponseRecord, Verdict

TOKEN_PATTERNS = [
    re.compile(r'name=["\']?[a-z0-9_]*csrf[a-z0-9_]*["\']?\s+value=["\']?[a-zA-Z0-9]{8,}["\']?', re.I),
    re.compile(r"[a-fA-F0-9]{32,}"),
    re.compile(r"\b\d{10,13}\b"),
    re.compile(r'&?[a-z0-9_]*_token=[^&\s"\']+', re.I),
]

_REDIRECT_CODES = {301, 302, 303, 307, 308}
# A login redirect goes to a path that smells like authentication.
_LOGIN_PATH_HINTS = (
    "login", "signin", "sign-in", "sign_in", "logon", "signin.",
    "auth", "sso", "saml", "oauth", "session", "signin",
)


def normalize_body(body: str, payload: str | None = None) -> str:
    """Lower noise before comparing two responses."""
    text = body
    for pattern in TOKEN_PATTERNS:
        text = pattern.sub("", text)
    if payload:
        escaped = html_module.escape(payload)
        text = text.replace(payload, "")
        text = text.replace(escaped, "")
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def is_stable(responses: list[ResponseRecord], threshold: float = 0.98) -> bool:
    if len(responses) < 2:
        return False
    first = responses[0]
    base = normalize_body(first.body)
    for response in responses[1:]:
        if response.status != first.status:
            return False
        if similarity(normalize_body(response.body), base) < threshold:
            return False
    return True


def _looks_like_login_location(location: str) -> bool:
    path = urlsplit(location or "").path.lower()
    return any(hint in path for hint in _LOGIN_PATH_HINTS)


def _has_login_form(body: str) -> bool:
    """True when the body contains a login-form structure: a password field
    inside a form whose action (or the document) hints at authentication."""
    soup = BeautifulSoup(body, "html.parser")
    password = soup.find("input", {"type": "password"})
    if password is None:
        return False
    form = password.find_parent("form")
    if form is not None:
        action = (form.get("action") or "").lower()
        if _looks_like_login_location(action):
            return True
    # A password box anywhere in a page that mentions authentication is enough.
    lowered = body.lower()
    return "login" in lowered or "sign in" in lowered


def is_login_response(response: ResponseRecord) -> bool:
    """Detect "not authenticated" responses precisely.

    Uses (1) a 401 status, (2) a redirect whose ``Location`` points at a login
    path, or (3) a login-form structure (password field + auth action). A bare
    403 or a page that merely *mentions* the word "login" is no longer treated
    as a login redirect.
    """
    if response.status == 401:
        return True
    if response.status in _REDIRECT_CODES:
        location = response.headers.get("location", "")
        return _looks_like_login_location(location)
    return _has_login_form(response.body)


def _diff_summary(base: str, candidate: str, limit: int = 160) -> str:
    """Return the first non-equal region of ``candidate`` vs ``base``, so a
    report can show *what* changed instead of a whole-page similarity score."""
    matcher = SequenceMatcher(None, base, candidate)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag != "equal":
            region = candidate[j1:j2] if j2 > j1 else base[i1:i2]
            return region[:limit]
    return ""


def _compare(
    base: ResponseRecord, candidate: ResponseRecord, payload: str | None = None
) -> dict:
    base_norm = normalize_body(base.body)
    cand_norm = normalize_body(candidate.body, payload)
    return {
        "status_match": candidate.status == base.status,
        "similarity": round(similarity(base_norm, cand_norm), 3),
        "diff": _diff_summary(base_norm, cand_norm),
    }


def classify_boolean(
    baseline: list[ResponseRecord],
    true_list: list[ResponseRecord],
    false_list: list[ResponseRecord],
    true_value: str,
    false_value: str,
) -> tuple[Verdict, str, dict]:
    """Decide whether a boolean differential is present.

    Returns (verdict, reason, evidence). ``suspected`` requires the baseline to
    be stable, the true conditions to match the baseline (status *and* body),
    and the false conditions to differ from it (status or body), consistently
    across rounds.

    The injected value for each round is stripped from that round's body before
    comparing, so a page that simply echoes the input does not look like a
    boolean blind injection.
    """
    if any(is_login_response(r) for r in baseline):
        return Verdict.UNDETERMINED, "redirected to login / not authenticated", {}
    if not is_stable(baseline):
        return Verdict.UNDETERMINED, "baseline responses are unstable", {}
    if not true_list or not false_list:
        return Verdict.UNDETERMINED, "missing comparison rounds", {}

    base = baseline[0]
    true_cmp = [_compare(base, r, true_value) for r in true_list]
    false_cmp = [_compare(base, r, false_value) for r in false_list]

    true_sims = [c["similarity"] for c in true_cmp]
    false_sims = [c["similarity"] for c in false_cmp]

    true_match = all(c["status_match"] for c in true_cmp) and min(true_sims) >= 0.95
    false_diff = (
        not all(c["status_match"] for c in false_cmp) or max(false_sims) < 0.95
    )

    evidence = {
        "baseline_status": base.status,
        "baseline_length": len(base.body),
        "true": true_cmp,
        "false": false_cmp,
    }
    if true_match and false_diff:
        return (
            Verdict.SUSPECTED,
            "true conditions match baseline while false conditions differ consistently",
            evidence,
        )
    return Verdict.NO_SIGNAL, "no consistent boolean difference observed", evidence


def round_dict(response: ResponseRecord, kind: str) -> dict:
    return {
        "kind": kind,
        "status": response.status,
        "length": len(response.body),
        "url": response.url,
    }
