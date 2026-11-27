"""Response comparison and verdict helpers.

Rules do not decide "vulnerable or not" on a single response; they compare
several responses after normalizing away dynamic content. These helpers keep
that logic in one place so every rule applies the same standard.
"""

from __future__ import annotations

import html as html_module
import re
from difflib import SequenceMatcher

from .models import ResponseRecord, Verdict

TOKEN_PATTERNS = [
    re.compile(r'name=["\']?[a-z0-9_]*csrf[a-z0-9_]*["\']?\s+value=["\']?[a-zA-Z0-9]{8,}["\']?', re.I),
    re.compile(r"[a-fA-F0-9]{32,}"),
    re.compile(r"\b\d{10,13}\b"),
    re.compile(r'&?[a-z0-9_]*_token=[^&\s"\']+', re.I),
]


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


def is_login_response(response: ResponseRecord) -> bool:
    if response.status in (301, 302, 303, 307, 308, 401, 403):
        return True
    lowered = response.body.lower()
    return "login" in lowered or "sign in" in lowered


def classify_boolean(
    baseline: list[ResponseRecord],
    true_list: list[ResponseRecord],
    false_list: list[ResponseRecord],
    true_value: str,
    false_value: str,
) -> tuple[Verdict, str, dict]:
    """Decide whether a boolean differential is present.

    Returns (verdict, reason, evidence). ``suspected`` requires the baseline to
    be stable, the true conditions to match the baseline, and the false
    conditions to differ from it, consistently across rounds.

    The injected value for each round is stripped from that round's body before
    comparing, so a page that simply echoes the input does not look like a
    boolean blind injection.
    """
    if any(is_login_response(r) for r in baseline):
        return Verdict.UNDETERMINED, "redirected to login / not authenticated", {}
    if not is_stable(baseline):
        return Verdict.UNDETERMINED, "baseline responses are unstable", {}

    base = normalize_body(baseline[0].body)
    true_norms = [normalize_body(r.body, true_value) for r in true_list]
    false_norms = [normalize_body(r.body, false_value) for r in false_list]

    true_sims = [similarity(base, t) for t in true_norms]
    false_sims = [similarity(base, f) for f in false_norms]

    true_match = min(true_sims) >= 0.95
    false_diff = max(false_sims) < 0.95

    evidence = {
        "baseline_length": len(baseline[0].body),
        "true_similarity": [round(s, 3) for s in true_sims],
        "false_similarity": [round(s, 3) for s in false_sims],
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
