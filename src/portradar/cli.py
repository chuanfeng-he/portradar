"""Command-line interface for `portradar` (`scan`, `why`, `audit`, `svg`, `serve`, `mcp`, `demo`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from portradar import __version__
from portradar.auditor import (
    build_snapshot,
    explain_owner,
    format_audit_terminal,
    format_json,
    format_markdown,
    format_sarif,
    format_scan_terminal,
    format_why_terminal,
)
from portradar.collectors.live import capture_snapshot
from portradar.config import RadarConfig, load_radar_config
from portradar.mcp_server import serve_mcp_stdio
from portradar.models import BindScope, PortListener, RadarSnapshot, Severity, StackCategory
from portradar.svg import render_badge_svg, render_radar_svg
from portradar.web import run_studio_server

_SUBCOMMANDS: frozenset[str] = frozenset({"scan", "why", "audit", "svg", "serve", "mcp", "demo"})


def _use_ansi_color(no_color_flag: bool) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _filter_snapshot(
    snapshot: RadarSnapshot,
    scope: str,
    category: str | None,
    protocol: str,
    config: RadarConfig,
) -> RadarSnapshot:
    items: list[PortListener] = list(snapshot.listeners)
    if scope == "exposed":
        items = [x for x in items if x.is_exposed]
    elif scope != "all":
        items = [x for x in items if x.bind_scope.value == scope]

    if category:
        items = [x for x in items if x.stack_category.value == category]

    if protocol != "all":
        items = [x for x in items if x.protocol == protocol]

    if len(items) == len(snapshot.listeners):
        return snapshot

    return build_snapshot(
        listeners=tuple(items),
        platform_name=snapshot.platform_name,
        is_demo=snapshot.is_demo,
        generated_at=snapshot.generated_at,
        config=config,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level `portradar` CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="portradar",
        description=(
            "PortRadar — Local Port, Listening Socket, Process-Ancestry & Exposure Radar "
            "(CLI, Dark-Glass Web Studio & Read-Safe MCP Server)."
        ),
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"portradar {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # 1. scan
    p_scan = subparsers.add_parser(
        "scan",
        help="Scan active listening TCP/UDP ports, process ancestry, Git repos, and bind exposure.",
    )
    p_scan.add_argument("--demo", action="store_true", help="Use synthetic 11-listener workstation snapshot.")
    p_scan.add_argument(
        "--scope",
        choices=["all", "exposed", "loopback", *[s.value for s in BindScope]],
        default="all",
        help="Filter sockets by bind perimeter scope.",
    )
    p_scan.add_argument(
        "--category",
        choices=[c.value for c in StackCategory],
        default=None,
        help="Filter sockets by workload category.",
    )
    p_scan.add_argument(
        "--protocol",
        choices=["all", "tcp", "udp"],
        default="all",
        help="Filter by transport protocol.",
    )
    p_scan.add_argument(
        "--format",
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Output format.",
    )
    p_scan.add_argument("--json", action="store_true", help="Shorthand for --format json.")
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")

    # 2. why <port_or_pid>
    p_why = subparsers.add_parser(
        "why",
        help="Explain 'Why is this port or PID running?' with full ancestry tree & Git attribution.",
    )
    p_why.add_argument("target", type=int, help="Port number (e.g. 8000) or PID (e.g. 4822).")
    p_why.add_argument("--pid", action="store_true", help="Match target strictly as a PID.")
    p_why.add_argument("--demo", action="store_true", help="Query synthetic demo snapshot.")
    p_why.add_argument(
        "--format",
        choices=["terminal", "json"],
        default="terminal",
        help="Output format.",
    )
    p_why.add_argument("--json", action="store_true", help="Shorthand for --format json.")
    p_why.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")

    # 3. audit
    p_audit = subparsers.add_parser(
        "audit",
        help="Run PRAD001–PRAD008 exposure & hygiene checks (Terminal, JSON, Markdown, SARIF 2.1.0).",
    )
    p_audit.add_argument("--demo", action="store_true", help="Audit synthetic demo snapshot.")
    p_audit.add_argument(
        "--format",
        choices=["terminal", "json", "markdown", "sarif"],
        default="terminal",
        help="Audit report format.",
    )
    p_audit.add_argument(
        "--fail-on",
        choices=["none", "critical", "high", "medium", "low"],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )
    p_audit.add_argument("-o", "--output", type=Path, default=None, help="Optional file path to write report.")
    p_audit.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")

    # 4. svg
    p_svg = subparsers.add_parser(
        "svg",
        help="Export CSS-animated dark-glass Port Topology Radar SVG and shields Hygiene Score badge.",
    )
    p_svg.add_argument("--demo", action="store_true", help="Render from synthetic demo snapshot.")
    p_svg.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output path for the 960x540 dark-glass radar SVG (prints to stdout if omitted without --badge).",
    )
    p_svg.add_argument(
        "--badge",
        type=Path,
        default=None,
        help="Optional output path for the shields-style Network Hygiene Score badge SVG.",
    )

    # 5. serve
    p_serve = subparsers.add_parser(
        "serve",
        help="Launch the local read-only Dark-Glass PortRadar Flight-Deck web studio.",
    )
    p_serve.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    p_serve.add_argument("--port", type=int, default=7780, help="Bind port (default: 7780).")
    p_serve.add_argument("--demo", action="store_true", help="Serve synthetic demo workstation data.")
    p_serve.add_argument(
        "--open-browser",
        action="store_true",
        help="Open the Flight-Deck URL in the default desktop browser.",
    )
    p_serve.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not open a browser automatically (default behavior).",
    )

    # 6. mcp
    p_mcp = subparsers.add_parser(
        "mcp",
        help="Start the strictly read-only stdio JSON-RPC 2.0 MCP server.",
    )
    p_mcp.add_argument("--demo", action="store_true", help="Default MCP tools to demo workstation data.")

    # 7. demo
    p_demo = subparsers.add_parser(
        "demo",
        help="Showcase PortRadar instantly using the realistic 11-listener synthetic workstation.",
    )
    p_demo.add_argument(
        "--format",
        choices=["terminal", "json", "markdown"],
        default="terminal",
        help="Showcase output format.",
    )
    p_demo.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entrypoint for `portradar` and `python -m portradar`."""
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    if not raw_args:
        normalized_args = ["scan"]
    elif raw_args[0] not in _SUBCOMMANDS and raw_args[0] not in {"-h", "--help", "-V", "--version"}:
        normalized_args = ["scan", *raw_args]
    else:
        normalized_args = raw_args

    parser = build_parser()
    args = parser.parse_args(normalized_args)
    config = load_radar_config()

    cmd = str(args.command)

    if cmd == "scan":
        snap = capture_snapshot(demo=bool(args.demo), config=config)
        snap = _filter_snapshot(
            snap,
            scope=str(args.scope),
            category=args.category,
            protocol=str(args.protocol),
            config=config,
        )
        fmt = "json" if bool(args.json) else str(args.format)
        if fmt == "json":
            print(format_json(snap))
        elif fmt == "markdown":
            print(format_markdown(snap), end="")
        else:
            print(format_scan_terminal(snap, color=_use_ansi_color(bool(args.no_color))))
        return 0

    if cmd == "why":
        snap = capture_snapshot(demo=bool(args.demo), config=config)
        target_num = int(args.target)
        q_port: int | None = None if bool(args.pid) else target_num
        q_pid: int | None = target_num
        report = explain_owner(snap, port=q_port, pid=q_pid)
        fmt = "json" if bool(args.json) else str(args.format)
        if fmt == "json":
            print(json.dumps(report, indent=2))
        else:
            print(
                format_why_terminal(
                    snap,
                    port=q_port,
                    pid=q_pid,
                    color=_use_ansi_color(bool(args.no_color)),
                )
            )
        return 0 if report.get("found") else 1

    if cmd == "audit":
        snap = capture_snapshot(demo=bool(args.demo), config=config)
        fmt = str(args.format)
        if fmt == "json":
            rendered = format_json(snap) + "\n"
        elif fmt == "markdown":
            rendered = format_markdown(snap)
        elif fmt == "sarif":
            rendered = format_sarif(snap, tool_version=__version__) + "\n"
        else:
            rendered = format_audit_terminal(snap, color=_use_ansi_color(bool(args.no_color))) + "\n"

        out_path: Path | None = args.output
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
        else:
            print(rendered, end="")

        fail_on_raw = str(args.fail_on) if args.fail_on is not None else config.fail_on
        if fail_on_raw and fail_on_raw != "none":
            threshold = Severity(fail_on_raw)
            if any(f.severity.meets_threshold(threshold) for f in snap.findings):
                return 1
        return 0

    if cmd == "svg":
        snap = capture_snapshot(demo=bool(args.demo), config=config)
        radar_out: Path | None = args.output
        badge_out: Path | None = args.badge

        if radar_out is not None:
            radar_out.parent.mkdir(parents=True, exist_ok=True)
            radar_out.write_text(render_radar_svg(snap), encoding="utf-8")

        if badge_out is not None:
            badge_out.parent.mkdir(parents=True, exist_ok=True)
            badge_out.write_text(render_badge_svg(snap), encoding="utf-8")

        if radar_out is None and badge_out is None:
            print(render_radar_svg(snap), end="")
        return 0

    if cmd == "serve":
        should_open = bool(args.open_browser) and not bool(args.no_browser)
        run_studio_server(
            host=str(args.host),
            port=int(args.port),
            demo=bool(args.demo),
            open_browser=should_open,
            config=config,
        )
        return 0

    if cmd == "mcp":
        serve_mcp_stdio(
            server_version=__version__,
            default_demo=bool(args.demo),
            config=config,
        )
        return 0

    if cmd == "demo":
        snap = capture_snapshot(demo=True, config=config)
        fmt = str(args.format)
        if fmt == "json":
            print(format_json(snap))
        elif fmt == "markdown":
            print(format_markdown(snap), end="")
        else:
            color = _use_ansi_color(bool(args.no_color))
            print(format_scan_terminal(snap, color=color))
            print()
            print(format_audit_terminal(snap, color=color))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
