import pytest

from webscan.config import ConfigError, from_dict


def _profile(**overrides):
    data = {
        "base_url": "http://127.0.0.1:4280",
        "allowed_hosts": ["127.0.0.1"],
        "allowed_schemes": ["http"],
        "allowed_paths": ["/"],
        "rules": ["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"],
    }
    data.update(overrides)
    return data


def test_valid_profile():
    profile = from_dict(_profile())
    assert profile.rules == ["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"]


def test_unknown_rule_id_rejected():
    with pytest.raises(ConfigError):
        from_dict(_profile(rules=["HDR-01", "NO-SUCH-RULE"]))


def test_illegal_scheme_rejected():
    with pytest.raises(ConfigError):
        from_dict(_profile(allowed_schemes=["ftp"]))


def test_illegal_path_rejected():
    with pytest.raises(ConfigError):
        from_dict(_profile(allowed_paths=["vulnerabilities"]))


def test_empty_allowed_hosts_rejected():
    with pytest.raises(ConfigError):
        from_dict(_profile(allowed_hosts=[]))
