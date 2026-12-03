import pytest

from webscan.models import TargetProfile
from webscan.scope import ScopeError, is_allowed, validate_base


def make_profile(**kwargs):
    defaults = dict(
        base_url="http://127.0.0.1:4280/",
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        allowed_paths=["/"],
    )
    defaults.update(kwargs)
    return TargetProfile(**defaults)


def test_same_host_allowed():
    profile = make_profile()
    assert is_allowed("http://127.0.0.1:4280/vulnerabilities/sqli/", profile) is True


def test_external_host_blocked():
    profile = make_profile()
    assert is_allowed("http://evil.example/", profile) is False


def test_scheme_blocked():
    profile = make_profile()
    assert is_allowed("https://127.0.0.1:4280/", profile) is False


def test_port_mismatch_blocked():
    profile = make_profile()  # base_url on port 4280
    assert is_allowed("http://127.0.0.1:9999/", profile) is False


def test_default_port_equivalence():
    profile = make_profile(base_url="http://127.0.0.1/")
    assert is_allowed("http://127.0.0.1:80/", profile) is True
    assert is_allowed("http://127.0.0.1:8080/", profile) is False


def test_path_prefix():
    profile = make_profile(allowed_paths=["/vulnerabilities"])
    assert is_allowed("http://127.0.0.1:4280/vulnerabilities/sqli/", profile) is True
    assert is_allowed("http://127.0.0.1:4280/login.php", profile) is False


def test_validate_base_requires_allowed_hosts():
    profile = make_profile(allowed_hosts=[])
    with pytest.raises(ScopeError):
        validate_base(profile)


def test_validate_base_ok():
    validate_base(make_profile())
