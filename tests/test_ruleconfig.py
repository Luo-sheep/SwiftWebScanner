import pytest

from webscan.models import RuleConfig
from webscan.ruleconfig import (
    RuleConfigError,
    load_rule_configs,
    parse_rule_config,
)
from webscan.rules import RULE_REGISTRY, build_rules


def test_all_bundled_rules_load_and_are_registered():
    configs = load_rule_configs()
    ids = {c.rule_id for c in configs}
    assert {
        "HDR-01", "SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04", "XSS-01", "XSS-02",
        "SSRF-01", "CSRF-01", "FILE-01", "IDOR-01", "RATE-01",
    } <= ids
    # every config maps to a registered rule class
    for config in configs:
        assert config.rule_id in RULE_REGISTRY


def test_configs_are_sorted_by_priority():
    configs = load_rule_configs()
    priorities = [c.priority for c in configs]
    assert priorities == sorted(priorities)


def test_disabled_rule_is_skipped_by_factory():
    configs = [
        RuleConfig(rule_id="HDR-01", name="h", kind="passive", enabled=False, priority=1),
        RuleConfig(rule_id="XSS-01", name="x", kind="active", enabled=True, priority=2),
        RuleConfig(rule_id="FILE-01", name="f", kind="upload", enabled=True, priority=3),
        RuleConfig(rule_id="IDOR-01", name="i", kind="standalone", enabled=True, priority=4),
    ]
    passive, active, upload, standalone = build_rules(configs)
    assert passive == []
    assert [r.meta.rule_id for r in active] == ["XSS-01"]
    assert [r.meta.rule_id for r in upload] == ["FILE-01"]
    assert [r.meta.rule_id for r in standalone] == ["IDOR-01"]


def test_parse_rule_config_rejects_bad_severity():
    with pytest.raises(RuleConfigError):
        parse_rule_config({"rule_id": "X", "name": "n", "kind": "active", "severity": "critical"})


def test_parse_rule_config_rejects_bad_kind():
    with pytest.raises(RuleConfigError):
        parse_rule_config({"rule_id": "X", "name": "n", "kind": "sideways"})


def test_parse_rule_config_accepts_minimal():
    config = parse_rule_config({"rule_id": "X", "name": "n", "kind": "active"})
    assert config.enabled is True
    assert config.severity == "medium"
    assert config.match_patterns == []
