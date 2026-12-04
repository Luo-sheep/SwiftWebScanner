"""Built-in rules: auto-registration and factory.

Importing the rule modules registers each class in ``RULE_REGISTRY`` via
``Rule.__init_subclass__``. The engine never hard-codes a rule list: it loads
the configs from ``rules_config/`` and calls :func:`build_rules`.
"""

from __future__ import annotations

from . import (  # noqa: F401  (register)
    csrf,
    file_upload,
    headers,
    idor,
    rate_limit,
    sqli_auth_bypass,
    sqli_boolean,
    sqli_error,
    sqli_time,
    ssrf,
    xss_reflected,
    xss_stored,
)
from .base import (
    ActiveRule,
    PassiveRule,
    RULE_REGISTRY,
    Rule,
    ScanContext,
    StandaloneContext,
    StandaloneRule,
    UploadContext,
    UploadRule,
)
from .csrf import CsrfRule
from .file_upload import FileUploadRule
from .headers import SecurityHeadersRule
from .idor import IdorRule
from .rate_limit import RateLimitRule
from .sqli_auth_bypass import SqliAuthBypassRule
from .sqli_boolean import SqliBooleanRule
from .sqli_error import SqliErrorRule
from .sqli_time import SqliTimeRule
from .ssrf import SsrfRule
from .xss_reflected import XssReflectedRule
from .xss_stored import XssStoredRule

__all__ = [
    "RULE_REGISTRY",
    "Rule",
    "PassiveRule",
    "ActiveRule",
    "UploadRule",
    "StandaloneRule",
    "ScanContext",
    "UploadContext",
    "StandaloneContext",
    "SecurityHeadersRule",
    "SqliErrorRule",
    "SqliBooleanRule",
    "SqliTimeRule",
    "SqliAuthBypassRule",
    "XssReflectedRule",
    "XssStoredRule",
    "SsrfRule",
    "CsrfRule",
    "FileUploadRule",
    "IdorRule",
    "RateLimitRule",
    "build_rules",
    "get_rule",
]


def build_rules(configs):
    """Instantiate every enabled rule from its config, sorted by priority."""
    passive: list[PassiveRule] = []
    active: list[ActiveRule] = []
    upload: list[UploadRule] = []
    standalone: list[StandaloneRule] = []
    for config in sorted(configs, key=lambda c: (c.priority, c.rule_id)):
        if not config.enabled:
            continue
        cls = RULE_REGISTRY.get(config.rule_id)
        if cls is None:
            raise KeyError(f"no rule class registered for {config.rule_id!r}")
        instance = cls(config)
        if config.kind == "passive":
            passive.append(instance)
        elif config.kind == "upload":
            upload.append(instance)
        elif config.kind == "standalone":
            standalone.append(instance)
        else:
            active.append(instance)
    return passive, active, upload, standalone


def get_rule(rule_id: str, configs=None):
    """Return a single rule instance for ``rule_id`` (handy for tests/tools)."""
    from ..ruleconfig import load_rule_configs

    configs = configs or load_rule_configs()
    for config in configs:
        if config.rule_id == rule_id and config.enabled:
            return RULE_REGISTRY[rule_id](config)
    raise KeyError(f"rule {rule_id!r} not found or disabled")
