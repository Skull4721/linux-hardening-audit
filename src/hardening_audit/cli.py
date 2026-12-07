"""Command-line interface: scan, list, compare, demo."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .registry import all_checks
from .report import compare, compare_text, to_console, to_html, to_json
from .runner import build_report, default_reader, select_checks


def _write(path: str, text: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(text, encoding="utf-8")


def cmd_scan(args: argparse.Namespace) -> int:
    root = args.root
    if not os.path.isdir(root):
        print(f"error: --root {root} is not a directory", file=sys.stderr)
        return 2
    checks = select_checks(all_checks(), args.only or (), args.skip or ())
    if not checks:
        print("error: --only/--skip left no checks to run", file=sys.stderr)
        return 2
    report = build_report(default_reader(root), checks)
    return _emit(report, args)


def _emit(report, args: argparse.Namespace) -> int:
    if args.json:
        _write(args.json, to_json(report))
    if args.html:
        _write(args.html, to_html(report))
    if args.format == "json":
        sys.stdout.write(to_json(report))
    else:
        color = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
        sys.stdout.write(to_console(report, color=color, verbose=args.verbose))
        for label, path in (("JSON", args.json), ("HTML", args.html)):
            if path:
                print(f"{label} report written to {path}")
    if args.fail_under is not None and (report.score is None or report.score < args.fail_under):
        print(f"Score {report.score} is below --fail-under {args.fail_under}", file=sys.stderr)
        return 1
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    for c in sorted(all_checks(), key=lambda c: c.id):
        tag = f" [ansible: {c.ansible_tag}]" if c.ansible_tag else ""
        print(f"{c.id:<8} {c.severity.value:<8} {c.category:<18} {c.title}{tag}")
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).read_text(encoding="utf-8"))
    diff = compare(before, after)
    sys.stdout.write(compare_text(diff))
    if args.require_improvement and (diff["delta"] is None or diff["delta"] <= 0):
        print("error: score did not improve", file=sys.stderr)
        return 1
    if args.fail_on_regression and diff["regressed"]:
        print("error: some checks regressed", file=sys.stderr)
        return 1
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    return _emit(run_demo(args.profile), args)


def _add_output_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", metavar="PATH", help="write a JSON report to PATH")
    p.add_argument("--html", metavar="PATH", help="write an HTML report to PATH")
    p.add_argument("--format", choices=("text", "json"), default="text", help="stdout format")
    p.add_argument("--fail-under", type=float, metavar="SCORE", help="exit 1 if score < SCORE")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("-v", "--verbose", action="store_true", help="show evidence for every check")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hardening-audit",
        description="Audit a Linux server against CIS-style hardening checks.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="audit this host (or a mounted image with --root)")
    scan.add_argument("--root", default="/", help="audit files under this directory (default /)")
    scan.add_argument(
        "--only", action="append", metavar="ID", help="run only these check ids/prefixes/categories"
    )
    scan.add_argument(
        "--skip", action="append", metavar="ID", help="skip these check ids/prefixes/categories"
    )
    _add_output_args(scan)
    scan.set_defaults(func=cmd_scan)

    lst = sub.add_parser("list", help="list all checks")
    lst.set_defaults(func=cmd_list)

    cmp_ = sub.add_parser("compare", help="compare two JSON reports (before/after)")
    cmp_.add_argument("before")
    cmp_.add_argument("after")
    cmp_.add_argument("--require-improvement", action="store_true", help="exit 1 unless the score went up")
    cmp_.add_argument(
        "--fail-on-regression", action="store_true", help="exit 1 if any check went pass -> fail"
    )
    cmp_.set_defaults(func=cmd_compare)

    demo = sub.add_parser("demo", help="audit a generated sample host (no changes to this machine)")
    demo.add_argument("--profile", choices=("weak", "hardened"), default="weak")
    _add_output_args(demo)
    demo.set_defaults(func=cmd_demo)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))
