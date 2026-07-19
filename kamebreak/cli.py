"""kameBreak command-line interface.

    kamebreak run --config config.yaml --authorized [--scope scope.txt]
                  [--ack "<phrase>"] [--json out.json] [--html out.html]

AUTHORIZED USE ONLY. Only test systems you own or have explicit written
permission to test.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Set

from . import __version__
from .config import ConfigError, load_config
from .engine import DEFAULT_SIMILARITY_RATIO, DEFAULT_SUCCESS_STATUSES, EngineError, MatrixEngine
from .report import render_console, render_html, render_json
from .safety import REQUIRED_ACK, SafetyRefusal, check_authorization

NOTICE = (
    "Authorized use only — only test systems you own or have explicit written "
    "permission to test."
)

BANNER = (
    "============================================================\n"
    " kameBreak — multi-tenant authorization testing harness\n"
    " " + NOTICE + "\n"
    " Unauthorized testing may be illegal and is solely your responsibility.\n"
    "============================================================"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kamebreak",
        description=(
            "kameBreak — multi-tenant authorization (IDOR / BOLA / privilege-escalation) "
            "testing harness.\n\n" + NOTICE
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=NOTICE,
    )
    parser.add_argument("--version", action="version", version=f"kamebreak {__version__}")

    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser(
        "run",
        help="Run the authorization matrix against a config.",
        description="Run the authorization matrix against the targets in --config.\n\n" + NOTICE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=NOTICE,
    )
    run_p.add_argument("--config", required=True, help="Path to the YAML config file.")
    run_p.add_argument(
        "--authorized",
        action="store_true",
        help="REQUIRED. Assert you are authorized to test the configured target.",
    )
    run_p.add_argument(
        "--scope",
        help="Path to a scope allowlist file (one host per line). The base_url host must appear here.",
    )
    run_p.add_argument(
        "--ack",
        metavar="PHRASE",
        help=f'Explicit authorization acknowledgement. Must exactly equal: "{REQUIRED_ACK}"',
    )
    run_p.add_argument("--json", dest="json_out", metavar="PATH", help="Write JSON findings to PATH.")
    run_p.add_argument("--html", dest="html_out", metavar="PATH", help="Write an HTML report to PATH.")
    run_p.add_argument(
        "--similarity",
        type=float,
        default=DEFAULT_SIMILARITY_RATIO,
        help="Body-similarity threshold 0-1 for horizontal detection (default %(default)s).",
    )
    run_p.add_argument(
        "--success-statuses",
        default=",".join(str(s) for s in sorted(DEFAULT_SUCCESS_STATUSES)),
        help="Comma-separated success status codes (default %(default)s).",
    )
    run_p.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Per-request timeout in seconds (default %(default)s).",
    )
    return parser


def _parse_statuses(raw: str) -> Set[int]:
    out: Set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if part:
            out.add(int(part))
    return out


def cmd_run(args: argparse.Namespace) -> int:
    # 1. Load + validate config.
    try:
        config = load_config(args.config)
    except FileNotFoundError:
        print(f"[config error] file not found: {args.config}", file=sys.stderr)
        return 2
    except ConfigError as exc:
        print(f"[config error] {exc}", file=sys.stderr)
        return 2

    # 2. Safety gate (refuses without --authorized + scope/ack).
    try:
        reason = check_authorization(
            config.base_url, args.authorized, scope_path=args.scope, ack=args.ack
        )
    except SafetyRefusal as exc:
        print("[REFUSED] " + str(exc), file=sys.stderr)
        return 3
    print(f"[safety] {reason}", file=sys.stderr)

    # 3. Thresholds.
    try:
        statuses = _parse_statuses(args.success_statuses)
    except ValueError:
        print(f"[error] invalid --success-statuses: {args.success_statuses}", file=sys.stderr)
        return 2

    # 4. Run the matrix.
    engine = MatrixEngine(
        config,
        success_statuses=statuses,
        similarity_ratio=args.similarity,
        timeout=args.timeout,
    )
    try:
        findings = engine.run()
    except EngineError as exc:
        print(f"[engine error] {exc}", file=sys.stderr)
        return 2

    # 5. Report.
    print(render_console(findings, probes=len(engine.request_log)))

    meta = {
        "base_url": config.base_url,
        "similarity_threshold": args.similarity,
        "success_statuses": sorted(statuses),
        "probes": len(engine.request_log),
    }
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(render_json(findings, meta=meta))
        print(f"[+] JSON written to {args.json_out}", file=sys.stderr)
    if args.html_out:
        with open(args.html_out, "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, meta=meta))
        print(f"[+] HTML written to {args.html_out}", file=sys.stderr)

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Banner (with the authorized-use notice) on every invocation.
    print(BANNER, file=sys.stderr)
    if args.command == "run":
        return cmd_run(args)
    parser.print_help()
    return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
