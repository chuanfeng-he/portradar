"""Windows `netstat -ano` + `tasklist /FO CSV /NH` machine-output parser and collector."""

from __future__ import annotations

import csv
import io
import subprocess
from dataclasses import dataclass

from portradar.models import AncestorNode, PortListener, classify_bind_scope
from portradar.redact import redact_cmdline
from portradar.stacks import classify_stack

_TCP_LISTENING_STATES: frozenset[str] = frozenset(
    {
        "LISTENING",
        "LISTEN",
        "ABHÖREN",
        "ECOUTE",
        "ÉCOUTE",
        "ESCUCHANDO",
        "IN ASCOLTO",
    }
)


@dataclass(frozen=True)
class RawWinSocket:
    """Single listening TCP or bound UDP socket parsed from `netstat -ano`."""

    protocol: str
    ip_version: int
    bind_address: str
    port: int
    pid: int


@dataclass(frozen=True)
class WinTaskRecord:
    """Single process entry parsed from `tasklist /FO CSV /NH`."""

    pid: int
    image_name: str
    session_name: str
    rss_mb: float


def _split_win_endpoint(endpoint: str) -> tuple[str, int, int] | None:
    text = endpoint.strip()
    if ":" not in text:
        return None
    host_part, port_part = text.rsplit(":", 1)
    if not port_part.isdigit():
        return None
    port = int(port_part)
    if port <= 0:
        return None

    is_v6 = host_part.startswith("[")
    if host_part.startswith("[") and host_part.endswith("]"):
        host_part = host_part[1:-1]
    if "%" in host_part:
        host_part = host_part.split("%", 1)[0]
    if ":" in host_part:
        is_v6 = True

    if host_part == "*":
        host_part = "::" if is_v6 else "0.0.0.0"

    return (host_part, port, 6 if is_v6 else 4)


def parse_netstat_ano(netstat_text: str) -> list[RawWinSocket]:
    """Parse `netstat -ano` output into listening TCP and bound UDP sockets."""
    results: list[RawWinSocket] = []

    for raw_line in netstat_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        cols = stripped.split()
        proto_upper = cols[0].upper()

        if proto_upper == "TCP" and len(cols) >= 5:
            local_ep = cols[1]
            state = cols[3].upper()
            pid_raw = cols[4]
            if state not in _TCP_LISTENING_STATES or not pid_raw.isdigit():
                continue
            parsed_ep = _split_win_endpoint(local_ep)
            if parsed_ep is None:
                continue
            bind_address, port, ip_version = parsed_ep
            results.append(
                RawWinSocket(
                    protocol="tcp",
                    ip_version=ip_version,
                    bind_address=bind_address,
                    port=port,
                    pid=int(pid_raw),
                )
            )
        elif proto_upper == "UDP" and len(cols) >= 4:
            local_ep = cols[1]
            foreign_ep = cols[2]
            pid_raw = cols[3]
            if foreign_ep != "*:*" or not pid_raw.isdigit():
                continue
            parsed_ep = _split_win_endpoint(local_ep)
            if parsed_ep is None:
                continue
            bind_address, port, ip_version = parsed_ep
            results.append(
                RawWinSocket(
                    protocol="udp",
                    ip_version=ip_version,
                    bind_address=bind_address,
                    port=port,
                    pid=int(pid_raw),
                )
            )

    return results


def parse_tasklist_csv(tasklist_text: str) -> dict[int, WinTaskRecord]:
    """Parse `tasklist /FO CSV /NH` output keyed by PID."""
    records: dict[int, WinTaskRecord] = {}
    reader = csv.reader(io.StringIO(tasklist_text))
    for row in reader:
        if len(row) < 5:
            continue
        image_name = row[0].strip()
        pid_raw = row[1].strip()
        session_name = row[2].strip()
        mem_raw = row[4].strip()

        if not pid_raw.isdigit():
            continue
        pid = int(pid_raw)

        digits_only = "".join(ch for ch in mem_raw if ch.isdigit())
        rss_kb = int(digits_only) if digits_only else 0
        records[pid] = WinTaskRecord(
            pid=pid,
            image_name=image_name or "unknown.exe",
            session_name=session_name,
            rss_mb=round(rss_kb / 1024.0, 1),
        )

    return records


def assemble_win_listeners(
    netstat_text: str,
    tasklist_text: str,
    cmdline_by_pid: dict[int, str] | None = None,
) -> tuple[PortListener, ...]:
    """Combine `netstat -ano` and `tasklist /FO CSV /NH` outputs into `PortListener` objects."""
    raw_sockets = parse_netstat_ano(netstat_text)
    if not raw_sockets:
        return ()

    tasks = parse_tasklist_csv(tasklist_text)
    cmd_map = cmdline_by_pid if cmdline_by_pid is not None else {}

    seen: set[tuple[str, int, str, int, int]] = set()
    listeners: list[PortListener] = []

    for sock in raw_sockets:
        key = (sock.protocol, sock.ip_version, sock.bind_address, sock.port, sock.pid)
        if key in seen:
            continue
        seen.add(key)

        task = tasks.get(sock.pid)
        process_name = task.image_name if task is not None else "unknown"
        raw_cmd = cmd_map.get(sock.pid, process_name)
        cmdline_redacted, had_cli_secret = redact_cmdline(raw_cmd)
        rss_mb = task.rss_mb if task is not None else 0.0
        is_system_session = (
            (task is not None and task.session_name.lower() == "services") or sock.pid <= 4
        )

        stack_name, stack_category, _ = classify_stack(
            process_name=process_name,
            cmdline=cmdline_redacted,
            port=sock.port,
        )
        ancestry = (
            AncestorNode(
                pid=sock.pid,
                comm=process_name,
                cmdline_redacted=cmdline_redacted,
            ),
        )

        listeners.append(
            PortListener(
                port=sock.port,
                protocol=sock.protocol,
                ip_version=sock.ip_version,
                bind_address=sock.bind_address,
                bind_scope=classify_bind_scope(sock.bind_address),
                pid=sock.pid,
                process_name=process_name,
                cmdline_redacted=cmdline_redacted,
                had_cli_secret=had_cli_secret,
                uid=0 if is_system_session else None,
                is_root=False,
                rss_mb=rss_mb,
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


def collect_win_listeners() -> tuple[PortListener, ...]:
    """Run `netstat -ano` and `tasklist /FO CSV /NH` on Windows."""
    try:
        netstat_proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=6.0,
            check=False,
        )
    except OSError:
        return ()

    try:
        tasklist_proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=6.0,
            check=False,
        )
        tasklist_out = tasklist_proc.stdout
    except OSError:
        tasklist_out = ""

    return assemble_win_listeners(netstat_proc.stdout, tasklist_out)
