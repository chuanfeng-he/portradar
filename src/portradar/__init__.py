"""PortRadar — Local Port, Listening Socket, Process-Ancestry & Exposure Radar."""

from __future__ import annotations

__version__ = "0.1.0"

from portradar.auditor import (
    RULE_CATALOG,
    build_snapshot,
    compute_scorecard,
    evaluate_findings,
    explain_owner,
    format_audit_terminal,
    format_json,
    format_markdown,
    format_sarif,
    format_scan_terminal,
    format_why_terminal,
)
from portradar.collectors.demo import build_demo_listeners, build_demo_snapshot
from portradar.collectors.live import capture_snapshot, collect_live_listeners
from portradar.models import (
    AncestorNode,
    BindScope,
    Finding,
    PortListener,
    RadarSnapshot,
    Severity,
    StackCategory,
    Transport,
    classify_bind_scope,
)
from portradar.redact import anonymize_path, redact_cmdline
from portradar.stacks import classify_stack, detect_is_orphan
from portradar.svg import render_badge_svg, render_radar_svg

__all__ = [
    "__version__",
    "AncestorNode",
    "BindScope",
    "Finding",
    "PortListener",
    "RULE_CATALOG",
    "RadarSnapshot",
    "Severity",
    "StackCategory",
    "Transport",
    "anonymize_path",
    "build_demo_listeners",
    "build_demo_snapshot",
    "build_snapshot",
    "capture_snapshot",
    "classify_bind_scope",
    "classify_stack",
    "collect_live_listeners",
    "compute_scorecard",
    "detect_is_orphan",
    "evaluate_findings",
    "explain_owner",
    "format_audit_terminal",
    "format_json",
    "format_markdown",
    "format_sarif",
    "format_scan_terminal",
    "format_why_terminal",
    "redact_cmdline",
    "render_badge_svg",
    "render_radar_svg",
]
