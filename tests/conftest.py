"""Shared pytest fixtures: a local mock target and a ready-to-use profile."""

from __future__ import annotations

import threading
import warnings

import pytest

from tests.mock_server import make_server

from webscan.models import TargetProfile

# urllib3 on macOS with LibreSSL emits a harmless warning; keep test output clean.
warnings.filterwarnings("ignore", message=".*urllib3.*")


@pytest.fixture(scope="session")
def base_url():
    server = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture()
def profile(base_url) -> TargetProfile:
    return TargetProfile(
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        max_depth=2,
        max_pages=50,
        max_requests=1000,
        rate_per_sec=0,  # no throttling in tests
        timeout=5,
        rules=["HDR-01", "SQLI-01", "SQLI-02", "XSS-01"],
    )
