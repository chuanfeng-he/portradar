"""macOS and BSD `lsof -i -P -n -F pcnTu` + `ps` machine-output parser and collector."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from portradar.collectors.git_context import resolve_git_context
from portradar.models import AncestorNode, PortListener, classify_bind_scope
from portradar.redact import anonymize_path, redact_cmdline
from portradar.stacks import classify_stack, detect_is_orphan


@dataclass(frozen=True)
class RawLsofSocket:
    """Single listening TCP or bound UDP socket extracted from `lsof -F` field output."""

    pid: int
    comm: str
    uid: int | None
    protocol: str
    ip_version: int
    bind_address: str
    port: int


@dataclass(frozen=True)
class PsProcessRecord:
    """Parsed row from `ps -axo pid=,ppid=,uid=,rss=,etime=,comm=,args=`."""

    pid: int
    ppid: int
    uid: int
    rss_mb: float
    uptime_seconds: int
    comm: str
    cmdline_redacted: str
    had_cli_secret: bool


def parse_ps_etime(etime_raw: str) -> int:
    """Parse POSIX `ps` elapsed time (`[[dd-]hh:]mm:ss`) into total seconds."""
    text = etime_raw.strip()
    if not text:
        return 0

    days = 0
    if "-" in text:
        day_part, text = text.split("-", 1)
        if day_part.isdigit():
            days = int(day_part)

    parts = text.split(":")
    try:
        if len(parts) == 3:
            hours, mins, secs = int(parts[0]), int(parts[1]), int(parts[2])
        elif len(parts) == 2:
            hours, mins, secs = 0, int(parts[0]), int(parts[1])
        elif len(parts) == 1:
            hours, mins, secs = 0, 0, int(parts[0])
        else:
            return 0
    except ValueError:
        return 0

    return max(0, (((days * 24) + hours) * 3600) + (mins * 60) + secs)


def _split_lsof_endpoint(name_field: str, type_hint: str) -> tuple[str, int, int] | None:
    """Parse `n<addr>:<port>` from `lsof -F` into `(bind_address, port, ip_version)`."""
    if "->" in name_field:
        return None
    if ":" not in name_field:
        return None

    host_part, port_part = name_field.rsplit(":", 1)
    if not port_part.isdigit():
        return None
    port = int(port_part)
    if port <= 0:
        return None

    is_v6 = type_hint.upper() == "IPV6" or host_part.startswith("[")
    if host_part.startswith("[") and host_part.endswith("]"):
        host_part = host_part[1:-1]

    if host_part == "*":
        bind_address = "::" if is_v6 else "0.0.0.0"
    else:
        bind_address = host_part
        if ":" in bind_address:
            is_v6 = True

    return (bind_address, port, 6 if is_v6 else 4)


def parse_lsof_field_output(lsof_text: str) -> list[RawLsofSocket]:
    """Parse machine-readable `lsof -i -P -n -F` output into listening/bound sockets."""
    results: list[RawLsofSocket] = []

    cur_pid: int | None = None
    cur_comm = "unknown"
    cur_uid: int | None = None

    fd_proto = ""
    fd_type = ""
    fd_name = ""
    fd_tcp_states: list[str] = []

    def _flush_fd() -> None:
        nonlocal fd_proto, fd_type, fd_name, fd_tcp_states
        if cur_pid is None or not fd_name:
            fd_proto = ""
            fd_type = ""
            fd_name = ""
            fd_tcp_states = []
            return

        endpoint = _split_lsof_endpoint(fd_name, fd_type)
        if endpoint is not None:
            bind_address, port, ip_version = endpoint
            proto = fd_proto.lower()
            if not proto:
                proto = "tcp" if fd_tcp_states else "udp"

            is_listening_tcp = proto == "tcp" and ("ST=LISTEN" in fd_tcp_states or not fd_tcp_states)
            is_bound_udp = proto == "udp"
            if (proto == "tcp" and "ST=LISTEN" in fd_tcp_states) or is_bound_udp or (
                is_listening_tcp and not fd_proto and "ST=LISTEN" in fd_tcp_states
            ):
                results.append(
                    RawLsofSocket(
                        pid=cur_pid,
                        comm=cur_comm,
                        uid=cur_uid,
                        protocol=proto,
                        ip_version=ip_version,
                        bind_address=bind_address,
                        port=port,
                    )
                )

        fd_proto = ""
        fd_type = ""
        fd_name = ""
        fd_tcp_states = []

    for raw_line in lsof_text.splitlines():
        if not raw_line:
            continue
        tag = raw_line[0]
        val = raw_line[1:]

        if tag == "p":
            _flush_fd()
            cur_pid = int(val) if val.isdigit() else None
            cur_comm = "unknown"
            cur_uid = None
        elif tag == "c":
            cur_comm = val or "unknown"
        elif tag == "u":
            cur_uid = int(val) if val.isdigit() else None
        elif tag == "f":
            _flush_fd()
        elif tag == "P":
            fd_proto = val.strip().lower()
        elif tag == "t":
            fd_type = val.strip()
        elif tag == "n":
            if fd_name:
                _flush_fd()
            fd_name = val.strip()
        elif tag == "T":
            fd_tcp_states.append(val.strip().upper())

    _flush_fd()
    return results


def parse_ps_table(ps_text: str) -> dict[int, PsProcessRecord]:
    """Parse `ps -axo pid=,ppid=,uid=,rss=,etime=,comm=,args=` output keyed by PID."""
    records: dict[int, PsProcessRecord] = {}
    for raw_line in ps_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 6)
        if len(parts) < 6:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            uid = int(parts[2])
            rss_kb = int(parts[3])
        except ValueError:
            continue

        uptime_seconds = parse_ps_etime(parts[4])
        comm_raw = parts[5].rsplit("/", 1)[-1]
        args_raw = parts[6] if len(parts) >= 7 else comm_raw
        cmdline_redacted, had_cli_secret = redact_cmdline(args_raw)

        records[pid] = PsProcessRecord(
            pid=pid,
            ppid=ppid,
            uid=uid,
            rss_mb=round(rss_kb / 1024.0, 1),
            uptime_seconds=uptime_seconds,
            comm=comm_raw,
            cmdline_redacted=cmdline_redacted,
            had_cli_secret=had_cli_secret,
        )

    return records


def _build_ps_ancestry(
    pid: int,
    ps_table: dict[int, PsProcessRecord],
    fallback_comm: str,
    max_depth: int = 16,
) -> tuple[AncestorNode, ...]:
    chain_reversed: list[AncestorNode] = []
    visited: set[int] = set()
    cur = pid

    for _ in range(max_depth):
        if cur <= 0 or cur in visited:
            break
        visited.add(cur)
        rec = ps_table.get(cur)
        if rec is None:
            if cur == pid:
                chain_reversed.append(
                    AncestorNode(pid=pid, comm=fallback_comm, cmdline_redacted=fallback_comm)
                )
            elif cur == 1:
                chain_reversed.append(
                    AncestorNode(pid=1, comm="launchd", cmdline_redacted="/sbin/launchd")
                )
            break

        chain_reversed.append(
            AncestorNode(
                pid=rec.pid,
                comm=rec.comm,
                cmdline_redacted=rec.cmdline_redacted,
            )
        )
        if cur == 1 or rec.ppid <= 0:
            break
        cur = rec.ppid

    chain_reversed.reverse()
    return tuple(chain_reversed)


def assemble_bsd_listeners(
    lsof_text: str,
    ps_text: str,
    cwd_by_pid: dict[int, str] | None = None,
) -> tuple[PortListener, ...]:
    """Combine `lsof -F` sockets and `ps` process records into typed `PortListener` objects."""
    raw_sockets = parse_lsof_field_output(lsof_text)
    if not raw_sockets:
        return ()

    ps_table = parse_ps_table(ps_text)
    cwd_map = cwd_by_pid if cwd_by_pid is not None else {}

    seen: set[tuple[str, int, str, int, int]] = set()
    listeners: list[PortListener] = []

    for sock in raw_sockets:
        key = (sock.protocol, sock.ip_version, sock.bind_address, sock.port, sock.pid)
        if key in seen:
            continue
        seen.add(key)

        rec = ps_table.get(sock.pid)
        process_name = rec.comm if rec is not None else sock.comm
        cmdline_redacted = rec.cmdline_redacted if rec is not None else sock.comm
        had_cli_secret = rec.had_cli_secret if rec is not None else False
        uid = rec.uid if rec is not None else sock.uid
        rss_mb = rec.rss_mb if rec is not None else 0.0
        uptime_seconds = rec.uptime_seconds if rec is not None else 0
        ppid = rec.ppid if rec is not None else None

        ancestry = _build_ps_ancestry(sock.pid, ps_table, fallback_comm=process_name)

        raw_cwd = cwd_map.get(sock.pid, "")
        git_repo: str | None = None
        git_branch: str | None = None
        cwd_display = ""
        if raw_cwd:
            git_repo, git_branch = resolve_git_context(Path(raw_cwd))
            cwd_display = anonymize_path(raw_cwd)

        stack_name, stack_category, is_user_workload = classify_stack(
            process_name=process_name,
            cmdline=cmdline_redacted,
            port=sock.port,
        )
        is_orphan = detect_is_orphan(
            pid=sock.pid,
            ppid=ppid,
            uid=uid,
            stack_category=stack_category,
            is_user_workload=is_user_workload,
            ancestry=ancestry,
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
                uid=uid,
                is_root=(uid == 0),
                rss_mb=rss_mb,
                uptime_seconds=uptime_seconds,
                cwd_display=cwd_display,
                git_repo=git_repo,
                git_branch=git_branch,
                stack_name=stack_name,
                stack_category=stack_category,
                ancestry=ancestry,
                is_orphan=is_orphan,
            )
        )

    listeners.sort(
        key=lambda item: (item.port, item.protocol, item.ip_version, item.bind_address, item.pid or 0)
    )
    return tuple(listeners)


def _collect_lsof_cwds(pids: set[int]) -> dict[int, str]:
    if not pids:
        return {}
    pid_arg = ",".join(str(p) for p in sorted(pids))
    try:
        proc = subprocess.run(
            ["lsof", "-a", "-p", pid_arg, "-d", "cwd", "-Fn"],
            capture_output=True,
            text=True,
            timeout=4.0,
            check=False,
        )
    except OSError:
        return {}

    cwds: dict[int, str] = {}
    cur_pid: int | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            cur_pid = int(line[1:])
        elif line.startswith("n") and cur_pid is not None:
            cwds[cur_pid] = line[1:].strip()
    return cwds


def collect_bsd_listeners() -> tuple[PortListener, ...]:
    """Run `lsof` + `ps` on macOS/BSD to collect active local listeners."""
    try:
        lsof_proc = subprocess.run(
            ["lsof", "-i", "-P", "-n", "-F", "pcnTtuP"],
            capture_output=True,
            text=True,
            timeout=6.0,
            check=False,
        )
    except OSError:
        return ()

    try:
        ps_proc = subprocess.run(
            ["ps", "-axo", "pid=,ppid=,uid=,rss=,etime=,comm=,args="],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        ps_output = ps_proc.stdout
    except OSError:
        ps_output = ""

    sockets = parse_lsof_field_output(lsof_proc.stdout)
    cwd_map = _collect_lsof_cwds({item.pid for item in sockets})
    return assemble_bsd_listeners(lsof_proc.stdout, ps_output, cwd_by_pid=cwd_map)
