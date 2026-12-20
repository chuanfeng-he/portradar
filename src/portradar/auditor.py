"""Network exposure & process-hygiene auditor (`PRAD001`–`PRAD008`) and multi-format reporters."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone

from portradar.config import RadarConfig
from portradar.models import (
    BindScope,
    Finding,
    PortListener,
    RadarSnapshot,
    Severity,
    StackCategory,
)


@dataclass(frozen=True)
class RuleSpec:
    """Metadata descriptor for a PortRadar audit rule."""

    rule_id: str
    severity: Severity
    cwe: str
    title: str
    help_text: str


RULE_CATALOG: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="PRAD001",
        severity=Severity.CRITICAL,
        cwe="CWE-284",
        title="Database or Cache Exposed on Wildcard Interface",
        help_text=(
            "Databases, caches, and vector stores bound to 0.0.0.0 or :: accept connections "
            "from untrusted LAN peers and adjacent containers."
        ),
    ),
    RuleSpec(
        rule_id="PRAD002",
        severity=Severity.CRITICAL,
        cwe="CWE-668",
        title="Local AI / LLM Runtime or Notebook Exposed on Wildcard Interface",
        help_text=(
            "Local LLM inference servers and notebooks frequently ship without authentication "
            "by default; binding to 0.0.0.0 or :: exposes prompts, local files, or GPU compute."
        ),
    ),
    RuleSpec(
        rule_id="PRAD003",
        severity=Severity.HIGH,
        cwe="CWE-250",
        title="User Dev/App Server Running as root on Unprivileged Port",
        help_text=(
            "Application and development servers listening on unprivileged ports (>= 1024) "
            "should never run as UID 0 (root)."
        ),
    ),
    RuleSpec(
        rule_id="PRAD004",
        severity=Severity.HIGH,
        cwe="CWE-214",
        title="Secret or API Token Passed in Plaintext CLI Arguments",
        help_text=(
            "Secrets passed via command-line flags are readable by unprivileged local processes "
            "through ps and /proc/<pid>/cmdline."
        ),
    ),
    RuleSpec(
        rule_id="PRAD005",
        severity=Severity.MEDIUM,
        cwe="CWE-404",
        title="Orphaned Dev Server Reparented to PID 1",
        help_text=(
            "Development servers whose parent shell or IDE exited unexpectedly remain attached "
            "to PID 1, holding ports and leaking memory."
        ),
    ),
    RuleSpec(
        rule_id="PRAD006",
        severity=Severity.MEDIUM,
        cwe="CWE-668",
        title="Hot-Reload Web Dev Server Bound to Wildcard Interface",
        help_text=(
            "Hot-reload web dev servers expose source maps, HMR websockets, and debug endpoints "
            "to every peer on the local network when bound to 0.0.0.0 or ::."
        ),
    ),
    RuleSpec(
        rule_id="PRAD007",
        severity=Severity.LOW,
        cwe="CWE-400",
        title="Multi-Instance Port Drift Detected",
        help_text=(
            "Three or more sequential ports occupied by the same dev stack typically indicate "
            "abandoned background dev-server tabs causing port auto-increment drift."
        ),
    ),
    RuleSpec(
        rule_id="PRAD008",
        severity=Severity.LOW,
        cwe="CWE-400",
        title="High-Memory Network Listener",
        help_text=(
            "Listeners exceeding the configured RSS threshold consume substantial workstation "
            "RAM and should be stopped when idle."
        ),
    ),
)

RULE_INDEX: dict[str, RuleSpec] = {spec.rule_id: spec for spec in RULE_CATALOG}

_SEVERITY_PENALTY: dict[Severity, int] = {
    Severity.CRITICAL: 14,
    Severity.HIGH: 8,
    Severity.MEDIUM: 4,
    Severity.LOW: 2,
}


def suggest_rebind_remediation(listener: PortListener) -> str:
    """Return a stack-specific safe loopback rebind or remediation command."""
    low_stack = listener.stack_name.lower()
    if "ollama" in low_stack:
        return (
            "Export OLLAMA_HOST=127.0.0.1:11434 before starting 'ollama serve' "
            "(or set Environment=\"OLLAMA_HOST=127.0.0.1:11434\" in its service override)."
        )
    if "redis" in low_stack:
        return (
            "Set 'bind 127.0.0.1 -::1' and 'protected-mode yes' in redis.conf, "
            "or launch with 'redis-server --bind 127.0.0.1'."
        )
    if "postgres" in low_stack:
        return "Set listen_addresses = '127.0.0.1' in postgresql.conf and reload PostgreSQL."
    if "mysql" in low_stack or "mariadb" in low_stack:
        return "Set bind-address = 127.0.0.1 in my.cnf and restart the database daemon."
    if "mongo" in low_stack:
        return "Pass '--bind_ip 127.0.0.1' to mongod or set net.bindIp: 127.0.0.1 in mongod.conf."
    if "jupyter" in low_stack:
        return "Launch Jupyter strictly on loopback: 'jupyter lab --ip=127.0.0.1 --no-browser'."
    if "vllm" in low_stack or "sglang" in low_stack or "uvicorn" in low_stack or "fastapi" in low_stack:
        return f"Pass '--host 127.0.0.1 --port {listener.port}' when starting {listener.stack_name}."
    if "next" in low_stack or "vite" in low_stack or "astro" in low_stack or "nuxt" in low_stack:
        return f"Remove '--host 0.0.0.0' or explicitly pass '--hostname 127.0.0.1 --port {listener.port}'."
    if "streamlit" in low_stack:
        return "Pass '--server.address 127.0.0.1' to 'streamlit run'."
    if "gradio" in low_stack:
        return "Set GRADIO_SERVER_NAME=127.0.0.1 instead of 0.0.0.0."
    return f"Rebind {listener.stack_name} on port {listener.port} from {listener.bind_address} to 127.0.0.1."


def evaluate_findings(
    listeners: tuple[PortListener, ...],
    config: RadarConfig | None = None,
) -> tuple[Finding, ...]:
    """Run `PRAD001`–`PRAD008` checks across all active socket listeners."""
    cfg = config if config is not None else RadarConfig()
    findings: list[Finding] = []
    seen_port_rules: set[tuple[str, int, int | None]] = set()

    def _emit(
        rule_id: str,
        port: int,
        pid: int | None,
        message: str,
        remediation: str,
    ) -> None:
        if rule_id in cfg.ignored_rules or port in cfg.ignored_ports:
            return
        dedup = (rule_id, port, pid)
        if dedup in seen_port_rules:
            return
        seen_port_rules.add(dedup)
        spec = RULE_INDEX[rule_id]
        findings.append(
            Finding(
                rule_id=spec.rule_id,
                severity=spec.severity,
                title=spec.title,
                port=port,
                pid=pid,
                message=message,
                remediation=remediation,
                cwe=spec.cwe,
            )
        )

    for item in listeners:
        if item.port in cfg.ignored_ports:
            continue

        pid_label = f"PID {item.pid}" if item.pid is not None else "unidentified PID"
        repo_ctx = f" [{item.git_display}]" if item.git_display else ""

        # PRAD001: Database or Cache Exposed on Wildcard 0.0.0.0 / ::
        if (
            item.bind_scope == BindScope.WILDCARD_PUBLIC
            and item.stack_category == StackCategory.DATABASE
        ):
            _emit(
                rule_id="PRAD001",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} is bound to "
                    f"wildcard {item.endpoint_display}, exposing data endpoints to all network interfaces."
                ),
                remediation=suggest_rebind_remediation(item),
            )

        # PRAD002: Local AI / LLM Runtime or Notebook Exposed on Wildcard 0.0.0.0 / ::
        if (
            item.bind_scope == BindScope.WILDCARD_PUBLIC
            and item.stack_category == StackCategory.AI_LLM
        ):
            _emit(
                rule_id="PRAD002",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} is bound to "
                    f"wildcard {item.endpoint_display}, exposing unauthenticated AI/notebook APIs on the LAN."
                ),
                remediation=suggest_rebind_remediation(item),
            )

        # PRAD003: User Dev/App Server Running as root (UID 0) on Unprivileged Port (>= 1024)
        if (
            item.is_root
            and item.port >= 1024
            and item.stack_category
            in (StackCategory.WEB_DEV, StackCategory.AI_LLM, StackCategory.CUSTOM)
        ):
            stop_hint = f"kill -15 {item.pid}" if item.pid is not None else "stop the root process"
            _emit(
                rule_id="PRAD003",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} is running as "
                    f"root (UID 0) on unprivileged port {item.port}."
                ),
                remediation=(
                    f"Gracefully stop the root instance ({stop_hint}) and relaunch under your "
                    f"non-root developer account without sudo; ports >= 1024 require no root privileges."
                ),
            )

        # PRAD004: Secret or API Token Passed in Plaintext CLI Arguments
        if item.had_cli_secret:
            _emit(
                rule_id="PRAD004",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} on port {item.port} "
                    f"received a secret or credential in plaintext CLI arguments ('{item.cmdline_redacted}')."
                ),
                remediation=(
                    "Remove credentials from CLI flags (readable by any local user via ps / /proc/<pid>/cmdline) "
                    "and load them from environment variables or a protected secret file."
                ),
            )

        # PRAD005: Orphaned Dev Server Reparented to PID 1
        if item.is_orphan:
            stop_cmd = f"kill -15 {item.pid}" if item.pid is not None else "terminate the orphaned process"
            _emit(
                rule_id="PRAD005",
                port=item.port,
                pid=item.pid,
                message=(
                    f"Orphaned {item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} is reparented "
                    f"to PID 1 while holding {item.endpoint_display} and {item.rss_mb:.1f} MB RSS "
                    f"(uptime {item.uptime_human})."
                ),
                remediation=(
                    f"If this dev server is no longer needed, reclaim port {item.port} cleanly with: {stop_cmd}"
                ),
            )

        # PRAD006: Hot-Reload Web Dev Server Bound to Wildcard 0.0.0.0 / ::
        if (
            item.bind_scope == BindScope.WILDCARD_PUBLIC
            and item.stack_category == StackCategory.WEB_DEV
        ):
            _emit(
                rule_id="PRAD006",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} is listening on "
                    f"wildcard {item.endpoint_display}, exposing dev endpoints and HMR sockets beyond localhost."
                ),
                remediation=suggest_rebind_remediation(item),
            )

        # PRAD008: High-Memory Listener (>= configured high_rss_mb, default 1536 MB)
        if item.rss_mb >= cfg.high_rss_mb:
            stop_cmd = f"kill -15 {item.pid}" if item.pid is not None else "stop idle listener"
            _emit(
                rule_id="PRAD008",
                port=item.port,
                pid=item.pid,
                message=(
                    f"{item.stack_name} ({item.process_name}, {pid_label}){repo_ctx} on port {item.port} "
                    f"is consuming {item.rss_mb:.1f} MB RSS (threshold {cfg.high_rss_mb:.0f} MB)."
                ),
                remediation=(
                    f"Verify model/cache memory budget or gracefully stop the runtime when idle ({stop_cmd})."
                ),
            )

    # PRAD007: Multi-Instance Port Drift (3+ sequential ports of the same dev/AI stack)
    by_stack: dict[str, dict[int, PortListener]] = {}
    for item in listeners:
        if item.port in cfg.ignored_ports:
            continue
        if item.stack_category not in (
            StackCategory.WEB_DEV,
            StackCategory.AI_LLM,
            StackCategory.CUSTOM,
        ):
            continue
        port_map = by_stack.setdefault(item.stack_name, {})
        port_map.setdefault(item.port, item)

    for stack_name, port_map in sorted(by_stack.items()):
        sorted_ports = sorted(port_map)
        if len(sorted_ports) < 3:
            continue

        runs: list[list[int]] = []
        current_run: list[int] = [sorted_ports[0]]
        for p_val in sorted_ports[1:]:
            if p_val == current_run[-1] + 1:
                current_run.append(p_val)
            else:
                if len(current_run) >= 3:
                    runs.append(current_run)
                current_run = [p_val]
        if len(current_run) >= 3:
            runs.append(current_run)

        for seq in runs:
            anchor = port_map[seq[-1]]
            stale_pids = [
                str(port_map[p].pid) for p in seq[:-1] if port_map[p].pid is not None
            ]
            port_list_str = ", ".join(f":{p}" for p in seq)
            cleanup_hint = (
                f"kill -15 {' '.join(stale_pids)}"
                if stale_pids
                else "stop stale duplicate dev-server tabs"
            )
            _emit(
                rule_id="PRAD007",
                port=anchor.port,
                pid=anchor.pid,
                message=(
                    f"{len(seq)} concurrent {stack_name} instances are occupying sequential ports "
                    f"({port_list_str}), indicating auto-increment port drift."
                ),
                remediation=(
                    f"Keep the active instance and gracefully stop older duplicate servers ({cleanup_hint})."
                ),
            )

    findings.sort(key=lambda f: (-f.severity.rank, f.port, f.rule_id))
    return tuple(findings)


def compute_scorecard(findings: tuple[Finding, ...]) -> tuple[int, str]:
    """Compute a 0–100 Network Hygiene Score and letter grade (`A+` through `F`)."""
    if not findings:
        return (100, "A+")

    deduction = sum(_SEVERITY_PENALTY[f.severity] for f in findings)
    score = max(0, 100 - deduction)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return (score, grade)


def build_snapshot(
    listeners: tuple[PortListener, ...],
    platform_name: str,
    is_demo: bool = False,
    generated_at: str | None = None,
    config: RadarConfig | None = None,
) -> RadarSnapshot:
    """Evaluate `PRAD001`–`PRAD008` findings and construct a scored `RadarSnapshot`."""
    ts = (
        generated_at
        if generated_at is not None
        else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    findings = evaluate_findings(listeners, config=config)
    score, grade = compute_scorecard(findings)
    return RadarSnapshot(
        generated_at=ts,
        platform_name=platform_name,
        is_demo=is_demo,
        listeners=listeners,
        findings=findings,
        score=score,
        grade=grade,
    )


def match_listeners_by_query(
    snapshot: RadarSnapshot,
    port: int | None = None,
    pid: int | None = None,
) -> tuple[list[PortListener], str]:
    """Resolve listeners matching a target `port` or `pid` (including ancestor PIDs)."""
    if port is not None:
        by_port = [item for item in snapshot.listeners if item.port == port]
        if by_port:
            return (by_port, "port")

    if pid is not None:
        by_pid = [
            item
            for item in snapshot.listeners
            if item.pid == pid or any(node.pid == pid for node in item.ancestry)
        ]
        if by_pid:
            return (by_pid, "pid")

    return ([], "none")


def explain_owner(
    snapshot: RadarSnapshot,
    port: int | None = None,
    pid: int | None = None,
) -> dict[str, object]:
    """Construct a structured 'Why Is This Running?' ownership & remediation report."""
    matched, matched_by = match_listeners_by_query(snapshot, port=port, pid=pid)
    if not matched:
        return {
            "found": False,
            "matched_by": "none",
            "query": {"port": port, "pid": pid},
            "message": "No active listener matched the requested port or PID.",
            "listeners": [],
            "findings": [],
        }

    matched_ports = {item.port for item in matched}
    matched_pids = {item.pid for item in matched if item.pid is not None}
    related_findings = [
        f.to_dict()
        for f in snapshot.findings
        if f.port in matched_ports and (f.pid in matched_pids or f.pid is None)
    ]

    explanations: list[dict[str, object]] = []
    for item in matched:
        graceful_stop = f"kill -15 {item.pid}" if item.pid is not None else None
        rebind_hint = (
            suggest_rebind_remediation(item)
            if item.bind_scope == BindScope.WILDCARD_PUBLIC
            else "Already safely scoped to non-wildcard interface."
        )
        explanations.append(
            {
                "listener": item.to_dict(),
                "why_summary": _compose_why_narrative(item),
                "rebind_remediation": rebind_hint,
                "graceful_stop_command": graceful_stop,
            }
        )

    return {
        "found": True,
        "matched_by": matched_by,
        "query": {"port": port, "pid": pid},
        "listeners": explanations,
        "findings": related_findings,
    }


def _compose_why_narrative(item: PortListener) -> str:
    launcher = (
        " -> ".join(f"{node.comm} ({node.pid})" for node in item.ancestry)
        if item.ancestry
        else f"{item.process_name} ({item.pid})"
    )
    repo_part = (
        f" inside Git repository '{item.git_display}' ({item.cwd_display})"
        if item.git_display
        else (f" from working directory '{item.cwd_display}'" if item.cwd_display else "")
    )
    orphan_note = (
        " Its original parent shell/IDE exited, leaving it orphaned under PID 1."
        if item.is_orphan
        else ""
    )
    scope_note = (
        " WARNING: Bound to wildcard 0.0.0.0/:: (reachable from LAN)."
        if item.bind_scope == BindScope.WILDCARD_PUBLIC
        else " Bound to local interface."
    )
    return (
        f"Port {item.port}/{item.protocol} is held by {item.stack_name}{repo_part}, "
        f"launched via [{launcher}] and running for {item.uptime_human} ({item.rss_mb:.1f} MB RSS)."
        f"{orphan_note}{scope_note}"
    )


# ---------------------------------------------------------------------------
# Terminal, JSON, Markdown & SARIF 2.1.0 Reporters
# ---------------------------------------------------------------------------


class _Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[38;5;203m"
    AMBER = "\033[38;5;214m"
    GREEN = "\033[38;5;42m"
    CYAN = "\033[38;5;81m"
    BLUE = "\033[38;5;75m"
    MAGENTA = "\033[38;5;177m"


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{code}{text}{_Ansi.RESET}"


def _grade_ansi(grade: str) -> str:
    if grade in {"A+", "A"}:
        return _Ansi.GREEN
    if grade in {"B", "C"}:
        return _Ansi.AMBER
    return _Ansi.RED


def _severity_ansi(sev: Severity) -> str:
    if sev == Severity.CRITICAL:
        return _Ansi.RED
    if sev == Severity.HIGH:
        return _Ansi.AMBER
    if sev == Severity.MEDIUM:
        return _Ansi.MAGENTA
    return _Ansi.CYAN


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "…"


def format_scan_terminal(snapshot: RadarSnapshot, color: bool = True) -> str:
    """Render an ANSI box-drawing radar overview table of all active listeners."""
    mode_tag = "DEMO WORKSTATION" if snapshot.is_demo else f"LIVE ({snapshot.platform_name})"
    grade_col = _grade_ansi(snapshot.grade)
    exposed_n = sum(1 for x in snapshot.listeners if x.bind_scope == BindScope.WILDCARD_PUBLIC)
    orphan_n = sum(1 for x in snapshot.listeners if x.is_orphan)
    total_rss = sum(x.rss_mb for x in snapshot.listeners)

    lines: list[str] = []
    title = _paint("PortRadar", _Ansi.BOLD + _Ansi.CYAN, color)
    score_badge = _paint(f"{snapshot.score}/100 ({snapshot.grade})", _Ansi.BOLD + grade_col, color)
    lines.append(
        f"╭─ {title} · Local Port, Process-Ancestry & Exposure Radar [{mode_tag}]"
    )
    lines.append(
        f"│  Hygiene Score: {score_badge}   Listeners: {len(snapshot.listeners)}   "
        f"0.0.0.0 Exposed: {exposed_n}   Orphans: {orphan_n}   Total RSS: {total_rss:.1f} MB"
    )
    lines.append(
        "├────────┬───────────┬──────────────────┬────────────────────────┬──────────┬────────┬──────────────────────────────┤"
    )
    lines.append(
        "│ PORT   │ PROTO     │ SCOPE / BIND     │ STACK                  │ PID      │ RSS    │ ANCESTRY / GIT REPO          │"
    )
    lines.append(
        "├────────┼───────────┼──────────────────┼────────────────────────┼──────────┼────────┼──────────────────────────────┤"
    )

    if not snapshot.listeners:
        lines.append(
            "│ (none) │ -         │ No active local listening sockets detected.                                                  │"
        )
    else:
        for item in snapshot.listeners:
            port_cell = f":{item.port:<5}"
            proto_cell = f"{item.transport.value:<9}"

            if item.bind_scope == BindScope.WILDCARD_PUBLIC:
                raw_scope = "0.0.0.0 EXPOSED" if item.ip_version == 4 else "[::] EXPOSED"
                scope_cell = _paint(f"{raw_scope:<16}", _Ansi.BOLD + _Ansi.RED, color)
            elif item.bind_scope == BindScope.LOOPBACK:
                raw_scope = "127.0.0.1 SAFE" if item.ip_version == 4 else "[::1] SAFE"
                scope_cell = _paint(f"{raw_scope:<16}", _Ansi.GREEN, color)
            else:
                raw_scope = _truncate(item.bind_address, 16)
                scope_cell = _paint(f"{raw_scope:<16}", _Ansi.AMBER, color)

            stack_raw = _truncate(item.stack_name, 22)
            stack_cell = f"{stack_raw:<22}"
            pid_raw = str(item.pid) if item.pid is not None else "-"
            if item.is_orphan:
                pid_raw = f"{pid_raw}*"
            pid_cell = f"{_truncate(pid_raw, 8):<8}"
            rss_cell = f"{item.rss_mb:>5.0f}M"

            if item.git_display:
                ctx_raw = f"{item.git_display}"
            elif len(item.ancestry) >= 2:
                ctx_raw = "→".join(node.comm for node in item.ancestry[-3:])
            else:
                ctx_raw = item.cwd_display or item.process_name
            if item.had_cli_secret:
                ctx_raw = f"[SECRET] {ctx_raw}"
            elif item.is_orphan:
                ctx_raw = f"[ORPHAN] {ctx_raw}"
            ctx_cell = f"{_truncate(ctx_raw, 28):<28}"

            lines.append(
                f"│ {port_cell} │ {proto_cell} │ {scope_cell} │ {stack_cell} │ {pid_cell} │ {rss_cell} │ {ctx_cell} │"
            )

    lines.append(
        "╰────────┴───────────┴──────────────────┴────────────────────────┴──────────┴────────┴──────────────────────────────╯"
    )
    if snapshot.findings:
        crit_high = sum(
            1 for f in snapshot.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
        )
        lines.append(
            f"  Audit: {len(snapshot.findings)} finding(s) ({crit_high} critical/high) — "
            "run 'portradar audit' or 'portradar why <port>' for full ancestry & remediation."
        )
    else:
        lines.append("  Audit: 0 exposure or process-hygiene findings detected.")
    return "\n".join(lines)


def format_why_terminal(
    snapshot: RadarSnapshot,
    port: int | None = None,
    pid: int | None = None,
    color: bool = True,
) -> str:
    """Render a detailed 'Why Is This Running?' ancestry tree & remediation card."""
    matched, matched_by = match_listeners_by_query(snapshot, port=port, pid=pid)
    target_label = f"port {port}" if port is not None and matched_by == "port" else f"PID {pid or port}"
    if not matched:
        return f"No active listener found matching {target_label}."

    blocks: list[str] = []
    for item in matched:
        header = _paint(
            f"Why Is Port {item.port}/{item.protocol.upper()} Running?",
            _Ansi.BOLD + _Ansi.CYAN,
            color,
        )
        scope_badge = (
            _paint(f"{item.endpoint_display} (WILDCARD EXPOSED)", _Ansi.BOLD + _Ansi.RED, color)
            if item.bind_scope == BindScope.WILDCARD_PUBLIC
            else _paint(f"{item.endpoint_display} ({item.bind_scope.value})", _Ansi.GREEN, color)
        )

        lines = [
            f"╭─ {header}",
            f"│  Stack      : {item.stack_name} ({item.stack_category.value})",
            f"│  Endpoint   : {scope_badge}",
            f"│  Process    : {item.process_name} (PID {item.pid if item.pid is not None else 'n/a'}, "
            f"UID {item.uid if item.uid is not None else 'n/a'}{' [ROOT]' if item.is_root else ''})",
            f"│  Resources  : {item.rss_mb:.1f} MB RSS · Uptime {item.uptime_human}",
        ]
        if item.cwd_display:
            lines.append(f"│  Workdir    : {item.cwd_display}")
        if item.git_display:
            lines.append(f"│  Git Repo   : {item.git_display}")
        lines.append(f"│  Command    : {item.cmdline_redacted}")
        lines.append("│")
        lines.append("│  Process Ancestry Chain (PID 1 -> Listener):")
        if item.ancestry:
            for idx, node in enumerate(item.ancestry):
                indent = "  " * idx
                branch = "└─" if idx > 0 else "●"
                orphan_tag = "  [ORPHANED TO PID 1]" if (item.is_orphan and idx == len(item.ancestry) - 1) else ""
                lines.append(
                    f"│    {indent}{branch} {node.comm} (pid={node.pid}) — {node.cmdline_redacted}{orphan_tag}"
                )
        else:
            lines.append("│    ● (Process ancestry unavailable — insufficient permissions)")

        item_findings = [
            f for f in snapshot.findings if f.port == item.port and (f.pid == item.pid or f.pid is None)
        ]
        if item_findings:
            lines.append("│")
            lines.append("│  Triggered Security & Hygiene Findings:")
            for finding in item_findings:
                sev_col = _severity_ansi(finding.severity)
                tag = _paint(
                    f"[{finding.severity.value.upper()} {finding.rule_id} · {finding.cwe}]",
                    _Ansi.BOLD + sev_col,
                    color,
                )
                lines.append(f"│    • {tag} {finding.title}")
                lines.append(f"│      Fix: {finding.remediation}")

        if item.pid is not None:
            lines.append("│")
            lines.append(f"│  Graceful Stop (read-only hint): kill -15 {item.pid}")
        lines.append("╰──────────────────────────────────────────────────────────────────────────────")
        blocks.append("\n".join(lines))

    return "\n\n".join(blocks)


def format_audit_terminal(snapshot: RadarSnapshot, color: bool = True) -> str:
    """Render `PRAD001`–`PRAD008` findings and Network Hygiene Scorecard for terminals."""
    grade_col = _grade_ansi(snapshot.grade)
    badge = _paint(f"{snapshot.score}/100 (Grade {snapshot.grade})", _Ansi.BOLD + grade_col, color)
    mode_tag = "DEMO" if snapshot.is_demo else snapshot.platform_name

    lines = [
        "╭──────────────────────────────────────────────────────────────────────────────╮",
        f"│  PortRadar Exposure & Process Hygiene Audit [{mode_tag}]",
        f"│  Scorecard: {badge} · {len(snapshot.findings)} finding(s) across {len(snapshot.listeners)} listener(s)",
        "╰──────────────────────────────────────────────────────────────────────────────╯",
    ]

    if not snapshot.findings:
        lines.append("  All active listeners passed PRAD001–PRAD008 checks (100/100 A+).")
        return "\n".join(lines)

    for finding in snapshot.findings:
        sev_col = _severity_ansi(finding.severity)
        sev_tag = _paint(
            f"{finding.severity.value.upper():<8}",
            _Ansi.BOLD + sev_col,
            color,
        )
        pid_str = f"PID {finding.pid}" if finding.pid is not None else "PID n/a"
        lines.append(
            f"\n  {sev_tag} {finding.rule_id} ({finding.cwe}) · Port :{finding.port} ({pid_str})"
        )
        lines.append(f"  Title : {finding.title}")
        lines.append(f"  Detail: {finding.message}")
        lines.append(f"  Fix   : {finding.remediation}")

    return "\n".join(lines)


def format_json(snapshot: RadarSnapshot) -> str:
    """Serialize `RadarSnapshot` into formatted JSON."""
    return json.dumps(snapshot.to_dict(), indent=2)


def format_markdown(snapshot: RadarSnapshot) -> str:
    """Render a GitHub-flavored Markdown report of listeners, ancestry, and audit findings."""
    mode = "Synthetic Demo Workstation" if snapshot.is_demo else f"Live Host (`{snapshot.platform_name}`)"
    lines = [
        "# PortRadar Network Exposure & Process-Ancestry Report",
        "",
        f"- **Network Hygiene Score**: **{snapshot.score}/100 ({snapshot.grade})**",
        f"- **Source**: {mode}",
        f"- **Active Listeners**: {len(snapshot.listeners)}",
        f"- **Findings**: {len(snapshot.findings)}",
        "",
        "## Listening Ports & Ancestry",
        "",
        "| Port | Transport | Bind Scope | Stack | PID | RSS (MB) | Git Repo / Ancestry |",
        "| :--- | :--- | :--- | :--- | :--- | ---: | :--- |",
    ]
    for item in snapshot.listeners:
        ctx = item.git_display or item.ancestry_chain_display
        pid_disp = str(item.pid) if item.pid is not None else "-"
        lines.append(
            f"| `{item.port}` | `{item.transport.value}` | `{item.endpoint_display}` (`{item.bind_scope.value}`) "
            f"| {item.stack_name} | `{pid_disp}` | {item.rss_mb:.1f} | `{ctx}` |"
        )

    lines.append("")
    lines.append("## Security & Hygiene Findings")
    lines.append("")
    if not snapshot.findings:
        lines.append("No exposure or hygiene issues detected (`100/100 A+`).")
    else:
        for finding in snapshot.findings:
            lines.append(
                f"### `[{finding.severity.value.upper()}]` {finding.rule_id}: {finding.title} (Port `{finding.port}`, {finding.cwe})"
            )
            lines.append("")
            lines.append(f"- **Detail**: {finding.message}")
            lines.append(f"- **Remediation**: {finding.remediation}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def format_sarif(snapshot: RadarSnapshot, tool_version: str = "0.1.0") -> str:
    """Serialize findings into OASIS SARIF 2.1.0 JSON format for GitHub Code Scanning."""
    level_map: dict[Severity, str] = {
        Severity.CRITICAL: "error",
        Severity.HIGH: "error",
        Severity.MEDIUM: "warning",
        Severity.LOW: "note",
    }

    sarif_rules = [
        {
            "id": spec.rule_id,
            "name": spec.title.replace(" ", ""),
            "shortDescription": {"text": spec.title},
            "help": {"text": spec.help_text},
            "defaultConfiguration": {"level": level_map[spec.severity]},
            "properties": {
                "tags": ["security", "network", "ports", spec.cwe],
                "severity": spec.severity.value,
            },
        }
        for spec in RULE_CATALOG
    ]

    sarif_results = [
        {
            "ruleId": finding.rule_id,
            "level": level_map[finding.severity],
            "message": {"text": f"{finding.message} Remediation: {finding.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f"socket://localhost:{finding.port}",
                        },
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [
                        {
                            "name": f"port:{finding.port}",
                            "kind": "resource",
                        }
                    ],
                }
            ],
            "properties": {
                "port": finding.port,
                "pid": finding.pid,
                "cwe": finding.cwe,
                "severity": finding.severity.value,
            },
        }
        for finding in snapshot.findings
    ]

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "portradar",
                        "version": tool_version,
                        "informationUri": "https://github.com/chuanfeng-he/portradar",
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2)
