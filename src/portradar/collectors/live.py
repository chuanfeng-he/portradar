"""Live cross-platform socket collector dispatcher (`linux_proc` / `ss`, `bsd_lsof`, `win_netstat`)."""

from __future__ import annotations

import re
import subprocess
import sys

from portradar.auditor import build_snapshot
from portradar.collectors.bsd_lsof import collect_bsd_listeners
from portradar.collectors.demo import build_demo_snapshot
from portradar.collectors.linux_proc import collect_linux_listeners
from portradar.collectors.win_netstat import collect_win_listeners
from portradar.config import RadarConfig
from portradar.models import AncestorNode, PortListener, RadarSnapshot, classify_bind_scope
from portradar.redact import redact_cmdline
from portradar.stacks import classify_stack

_SS_USERS_RE = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')


def parse_ss_fallback(ss_text: str) -> tuple[PortListener, ...]:
    """Parse `ss -H -tulnp` output on restricted Linux kernels where `/proc/net` is hidden."""
    seen: set[tuple[str, int, str, int, int | None]] = set()
    listeners: list[PortListener] = []

    for raw_line in ss_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        cols = stripped.split(None, 6)
        if len(cols) < 5:
            continue

        netid = cols[0].lower()
        state = cols[1].upper()
        local_ep = cols[4]
        proc_col = cols[6] if len(cols) >= 7 else ""

        if netid not in {"tcp", "udp"}:
            continue
        if netid == "tcp" and state != "LISTEN":
            continue
        if netid == "udp" and state not in {"UNCONN", "LISTEN"}:
            continue
        if ":" not in local_ep:
            continue

        host_raw, port_raw = local_ep.rsplit(":", 1)
        if not port_raw.isdigit():
            continue
        port = int(port_raw)
        if port <= 0:
            continue

        if "%" in host_raw and not host_raw.startswith("["):
            host_raw = host_raw.split("%", 1)[0]
        is_v6 = host_raw.startswith("[") or ":" in host_raw
        if host_raw.startswith("[") and host_raw.endswith("]"):
            host_raw = host_raw[1:-1]
        if "%" in host_raw:
            host_raw = host_raw.split("%", 1)[0]
        if host_raw == "*":
            host_raw = "::" if is_v6 else "0.0.0.0"

        ip_version = 6 if is_v6 else 4
        pid: int | None = None
        comm = "unknown"
        m_user = _SS_USERS_RE.search(proc_col)
        if m_user:
            comm = m_user.group(1)
            pid = int(m_user.group(2))

        dedup = (netid, ip_version, host_raw, port, pid)
        if dedup in seen:
            continue
        seen.add(dedup)

        cmdline_redacted, had_cli_secret = redact_cmdline(comm)
        stack_name, stack_category, _ = classify_stack(comm, cmdline_redacted, port)
        ancestry = (
            (AncestorNode(pid=pid, comm=comm, cmdline_redacted=cmdline_redacted),)
            if pid is not None
            else ()
        )

        listeners.append(
            PortListener(
                port=port,
                protocol=netid,
                ip_version=ip_version,
                bind_address=host_raw,
                bind_scope=classify_bind_scope(host_raw),
                pid=pid,
                process_name=comm,
                cmdline_redacted=cmdline_redacted,
                had_cli_secret=had_cli_secret,
                uid=None,
                is_root=False,
                rss_mb=0.0,
                uptime_seconds=0,
                cwd_display="",
                git_repo=None,
                git_branch=None,
                stack_name=stack_name,
                stack_category=stack_category,
                ancestry=ancestry,
                is_orphan=False,
            )
        )

    listeners.sort(
        key=lambda item: (item.port, item.protocol, item.ip_version, item.bind_address, item.pid or 0)
    )
    return tuple(listeners)


def collect_live_listeners(platform_override: str | None = None) -> tuple[PortListener, ...]:
    """Collect active local socket listeners for the running operating system."""
    plat = (platform_override or sys.platform).lower()

    if plat.startswith("linux"):
        listeners = collect_linux_listeners()
        if listeners:
            return listeners
        try:
            proc = subprocess.run(
                ["ss", "-H", "-tulnp"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            return parse_ss_fallback(proc.stdout)
        except OSError:
            return ()

    if plat == "darwin" or "bsd" in plat:
        return collect_bsd_listeners()

    if plat in {"win32", "cygwin", "msys"}:
        return collect_win_listeners()

    return ()


def capture_snapshot(
    demo: bool = False,
    config: RadarConfig | None = None,
) -> RadarSnapshot:
    """Capture either the synthetic `--demo` snapshot or a live OS snapshot."""
    if demo:
        return build_demo_snapshot(config=config)

    plat = sys.platform
    listeners = collect_live_listeners(platform_override=plat)
    return build_snapshot(
        listeners=listeners,
        platform_name=plat,
        is_demo=False,
        config=config,
    )
