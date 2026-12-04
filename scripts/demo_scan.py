"""Generate a complete demo report against the local mock target.

Run from the scanner directory:

    .venv/bin/python scripts/demo_scan.py

Writes ``reports/demo/`` with report.json / report.html / report.md / audit.jsonl
so the four output formats can be demonstrated without a live lab.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path

SCANNER_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SCANNER_ROOT))

from tests.mock_server import make_server  # noqa: E402

from webscan.audit import write_jsonl  # noqa: E402
from webscan.engine import run_scan  # noqa: E402
from webscan.models import TargetProfile  # noqa: E402
from webscan.report import write_html, write_json, write_markdown  # noqa: E402


def main() -> int:
    server = make_server()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"

    profile = TargetProfile(
        base_url=base_url,
        allowed_hosts=["127.0.0.1"],
        allowed_schemes=["http"],
        max_depth=2,
        max_pages=50,
        max_requests=1000,
        rate_per_sec=0,
        timeout=5,
        rules=["HDR-01", "CSRF-01", "SQLI-01", "SQLI-02", "SQLI-03", "SQLI-04", "XSS-01", "XSS-02", "SSRF-01", "FILE-01", "IDOR-01", "RATE-01"],
    )

    started = time.monotonic()
    result = run_scan(profile)
    elapsed = time.monotonic() - started

    out_dir = SCANNER_ROOT / "reports" / "demo"
    out_dir.mkdir(parents=True, exist_ok=True)
    write_json(result, str(out_dir / "report.json"))
    write_html(result, str(out_dir / "report.html"))
    write_markdown(result, str(out_dir / "report.md"))
    write_jsonl(result.audit, str(out_dir / "audit.jsonl"))

    server.shutdown()
    server.server_close()

    print(f"target:     {base_url}")
    print(f"status:     {result.status}")
    print(f"requests:   {result.stats['requests']}")
    print(f"findings:   {result.stats['findings']}")
    print(f"no_signal:  {result.stats['no_signal']}")
    print(f"elapsed:    {elapsed:.2f}s")
    print(f"wrote:      {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
