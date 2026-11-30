"""Command-line interface for Network Security Scanner (portwatch v4.0)."""

from __future__ import annotations

import argparse
import asyncio
import sys

from . import __version__
from .diff import load_baseline_and_diff
from .engine import scan_targets_async
from .reporters import (
    format_terminal_report,
    write_csv_report,
    write_html_report,
    write_json_report,
)
from .storage import DEFAULT_DB_PATH, ScanHistoryStore
from .targets import (
    PORT_PROFILES,
    expand_targets,
    find_external_targets,
    load_targets_file,
    parse_ports,
)
from .webui import launch_web_ui


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description=(
            "portwatch / Network Security Scanner v4.0 — Hardened async TCP recon, "
            "two-stage TLS inspection, SSE streaming Web Console, and SQLite drift tracking."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="IPv4 address(es), IP ranges (192.168.56.10-20), hostnames, or CIDR blocks.",
    )
    parser.add_argument(
        "--ui",
        action="store_true",
        help="Launch the hardened local HTML Web Console (SSE streaming + SQLite history + Drift tab)",
    )
    parser.add_argument(
        "--ui-port", type=int, default=8787, help="Local port for the Web Console (default: 8787)"
    )
    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB_PATH),
        help=f"SQLite scan history database path (default: {DEFAULT_DB_PATH})",
    )
    parser.add_argument(
        "-f", "--target-file", help="Path to a newline-delimited file of target IPs, ranges, or CIDRs"
    )
    parser.add_argument(
        "-p",
        "--ports",
        default="common",
        help=f"Port list, range, or profile ({', '.join(PORT_PROFILES)}). Default: common",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=0.6, help="Socket timeout in seconds (default: 0.6)"
    )
    parser.add_argument(
        "-c", "--concurrency", type=int, default=200, help="Max concurrent async sockets (default: 200)"
    )
    parser.add_argument(
        "--delay", type=float, default=0.0, help="Optional per-probe delay in seconds"
    )
    parser.add_argument(
        "-b", "--banner", action="store_true", help="Enable lightweight service banner grabbing"
    )
    parser.add_argument(
        "--http-audit", action="store_true", help="Audit HTTP security headers"
    )
    parser.add_argument(
        "--tls", action="store_true", help="Two-stage TLS certificate & cipher inspection"
    )
    parser.add_argument("--no-ptr", action="store_true", help="Disable reverse DNS (PTR) lookups")
    parser.add_argument(
        "--skip-discovery", action="store_true", help="Skip TCP host pre-discovery on multi-IP scans"
    )
    parser.add_argument(
        "--diff", dest="diff_baseline", help="Compare against a saved baseline JSON report"
    )
    parser.add_argument(
        "--allow-external",
        action="store_true",
        help="Acknowledge explicit authorization to scan non-RFC1918/non-loopback IPs (CLI & UI)",
    )
    parser.add_argument("--json", dest="json_out", help="Export scan report to JSON")
    parser.add_argument("--csv", dest="csv_out", help="Export flattened findings to CSV")
    parser.add_argument("--html", dest="html_out", help="Export dark-mode HTML report")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    parser.add_argument("-v", "--version", action="version", version=f"portwatch {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.ui:
        launch_web_ui(
            port=args.ui_port,
            open_browser=True,
            allow_external=args.allow_external,
            db_path=args.db,
        )
        return 0

    raw_specs: list[str] = list(args.targets)
    if args.target_file:
        try:
            raw_specs.extend(load_targets_file(args.target_file))
        except OSError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

    if not raw_specs:
        parser.error("Provide at least one target IP/CIDR/hostname, --target-file, or --ui.")

    try:
        ports = parse_ports(args.ports)
        targets = expand_targets(raw_specs)
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    external = find_external_targets(targets)
    if external and not args.allow_external:
        print(
            "Safety Guardrail: Target includes non-lab/public IP(s): "
            f"{', '.join(external[:5])}{'...' if len(external) > 5 else ''}\n"
            "Only scan systems you own or have explicit written authorization to test.\n"
            "Re-run with --allow-external to acknowledge authorization.",
            file=sys.stderr,
        )
        return 2

    target_label = ", ".join(raw_specs)
    report = asyncio.run(
        scan_targets_async(
            target_input=target_label,
            targets=targets,
            ports=ports,
            timeout=args.timeout,
            concurrency=args.concurrency,
            fetch_banner=args.banner,
            inspect_tls=args.tls,
            audit_http=args.http_audit or args.banner,
            resolve_ptr=not args.no_ptr,
            delay=args.delay,
            skip_discovery=args.skip_discovery,
        )
    )

    try:
        store = ScanHistoryStore(db_path=args.db)
        report["scan_id"] = store.save_scan(report)
    except OSError:
        pass

    if args.diff_baseline:
        try:
            report["diff"] = load_baseline_and_diff(args.diff_baseline, report)
        except (OSError, ValueError) as exc:
            print(f"Warning: Could not load baseline diff '{args.diff_baseline}': {exc}", file=sys.stderr)

    use_color = (not args.no_color) and sys.stdout.isatty()
    print(format_terminal_report(report, use_color=use_color))

    if args.json_out:
        write_json_report(report, args.json_out)
        print(f"JSON report saved to: {args.json_out}")
    if args.csv_out:
        write_csv_report(report, args.csv_out)
        print(f"CSV report saved to: {args.csv_out}")
    if args.html_out:
        write_html_report(report, args.html_out)
        print(f"HTML report saved to: {args.html_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
