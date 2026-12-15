"""Command-line interface for mountmap."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .audit import explain, list_mounts, load
from .model import MountmapError
from .render import render_audit, render_explain, render_list


def _extract_global(argv: List[str], parser: argparse.ArgumentParser) -> List[str]:
    """Allow global options before or after the subcommand."""
    values: List[str] = []
    rest: List[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token in ("--root", "--fail-on"):
            if index + 1 >= len(argv):
                parser.error("argument {}: expected one argument".format(token))
            values.extend([token, argv[index + 1]])
            index += 2
            continue
        if token.startswith("--root=") or token.startswith("--fail-on="):
            values.append(token)
            index += 1
            continue
        if token in ("--json", "--no-color"):
            values.append(token)
            index += 1
            continue
        rest.append(token)
        index += 1
    return values + rest


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mountmap",
        description="Audit fstab and systemd mount units inside a staged Linux root.",
    )
    parser.add_argument("--version", action="version", version="mountmap {}".format(__version__))
    parser.add_argument("--root", default="/", help="staged root directory (default: /)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI color")
    parser.add_argument(
        "--fail-on",
        choices=("findings", "never"),
        default="findings",
        help="exit 1 when findings are present (default) or always exit 0",
    )
    subparsers = parser.add_subparsers(dest="command")
    subparsers.add_parser("audit", help="report boot hazards in the merged mount table")
    subparsers.add_parser("list", help="print the merged mount table")
    explain_parser = subparsers.add_parser("explain", help="show one mountpoint and its findings")
    explain_parser.add_argument("target", help="mountpoint to explain")
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    return sys.stdout.isatty() and not args.no_color and not os.environ.get("NO_COLOR")


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if "--version" in raw:
        print("mountmap {}".format(__version__))
        return 0
    args = parser.parse_args(_extract_global(raw, parser))
    command = args.command or "audit"
    try:
        if command == "list":
            result = list_mounts(args.root)
        elif command == "explain":
            result = explain(args.root, args.target)
        else:
            result = load(args.root)
    except MountmapError as exc:
        print("mountmap: {}".format(exc), file=sys.stderr)
        return 2

    if args.json:
        if command == "list":
            payload = result.as_dict(command, __version__, include_findings=False)
        elif command == "explain":
            payload = result.as_dict(command, __version__, include_mounts=False)
        else:
            payload = result.as_dict(command, __version__)
        print(json.dumps(payload, indent=2))
    elif command == "list":
        sys.stdout.write(render_list(result))
    elif command == "explain":
        sys.stdout.write(render_explain(result, color=_use_color(args)))
    else:
        sys.stdout.write(render_audit(result, color=_use_color(args)))

    if command == "list" or command == "explain":
        return 0
    if args.fail_on == "never":
        return 0
    return 1 if result.findings else 0
