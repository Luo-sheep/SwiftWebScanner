"""Built-in rules. Importing this package exposes the registries."""

from .headers import SecurityHeadersRule
from .sqli_boolean import SqliBooleanRule
from .sqli_error import SqliErrorRule
from .xss_reflected import XssReflectedRule

PASSIVE_RULES = [SecurityHeadersRule()]
ACTIVE_RULES = [SqliErrorRule(), SqliBooleanRule(), XssReflectedRule()]

PASSIVE_BY_ID = {r.meta.rule_id: r for r in PASSIVE_RULES}
ACTIVE_BY_ID = {r.meta.rule_id: r for r in ACTIVE_RULES}

__all__ = [
    "PASSIVE_RULES",
    "ACTIVE_RULES",
    "PASSIVE_BY_ID",
    "ACTIVE_BY_ID",
    "SecurityHeadersRule",
    "SqliErrorRule",
    "SqliBooleanRule",
    "XssReflectedRule",
]
