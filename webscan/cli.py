"""Command-line interface."""

from __future__ import annotations

import argparse
import logging
import os
import sys

from . import __version__
from .audit import write_jsonl
from .config import ConfigError, load_profile
from .engine import plan_scan, run_scan
from .models import ScanResult
from .report import write_html, write_json, write_markdown
from .scope import ScopeError, validate_base


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webscan",
        description="minimal configurable web vulnerability scanner for course labs",
    )
    parser.add_argument("--version", action="version", version=f"webscan {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="run a scan against an authorized target")
    scan.add_argument("--profile", required=True, help="path to a JSON profile")
    scan.add_argument("--url", help="override profile.base_url")
    scan.add_argument("--out", default="reports", help="output directory (default: reports)")
    scan.add_argument(
        "--dry-run",
        action="store_true",
        help="only crawl and list parameters; do not run active rules",
    )
    scan.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.command != "scan":
        build_parser().print_help()
        return 2

    try:
        profile = load_profile(args.profile)
        if args.url:
            profile.base_url = args.url
        validate_base(profile)
    except (ConfigError, ScopeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    if args.dry_run:
        http, pages, points, upload_points = plan_scan(profile)
        print(f"target: {profile.base_url}")
        print(f"pages crawled: {len(pages)}")
        print(f"parameters found: {len(points)}")
        for point in points:
            print(
                f"  {point.method:4} {point.location:5} {point.param:12} "
                f"-> {point.url}"
            )
        print(f"upload fields found: {len(upload_points)}")
        for upoint in upload_points:
            print(
                f"  {upoint.method:4} file       {upoint.field:12} "
                f"-> {upoint.url}"
            )
        return 0

    result: ScanResult = run_scan(profile)

    os.makedirs(args.out, exist_ok=True)
    json_path = os.path.join(args.out, "report.json")
    html_path = os.path.join(args.out, "report.html")
    md_path = os.path.join(args.out, "report.md")
    audit_path = os.path.join(args.out, "audit.jsonl")
    write_json(result, json_path)
    write_html(result, html_path)
    write_markdown(result, md_path)
    write_jsonl(result.audit, audit_path)

    print(f"scan {result.status}")
    print(f"  pages: {result.stats['pages']}")
    print(f"  params: {result.stats['params']}")
    print(f"  requests: {result.stats['requests']}")
    print(f"  findings: {result.stats['findings']}")
    print(f"  no_signal: {result.stats['no_signal']}")
    print(f"  reports: {json_path}")
    print(f"           {html_path}")
    print(f"           {md_path}")
    print(f"           {audit_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
