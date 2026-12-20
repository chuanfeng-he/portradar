"""Pure-stdlib Linux `/proc/net/{tcp,tcp6,udp,udp6}` & `/proc/<pid>` socket-ancestry collector."""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from portradar.collectors.git_context import resolve_git_context
from portradar.models import (
    AncestorNode,
    PortListener,
    Transport,
    classify_bind_scope,
)
from portradar.redact import anonymize_path, redact_cmdline
from portradar.stacks import classify_stack, detect_is_orphan

ByteOrder = Literal["little", "big"]

_SOCKET_INODE_RE = re.compile(r"^(?:socket:\[(\d+)\]|\[0000\]:(\d+))$")
_REAL_PROC_ROOT = Path("/proc")


def _default_byteorder() -> ByteOrder:
    return "little" if sys.byteorder == "little" else "big"


def decode_proc_ipv4(hex_ip: str, byteorder: ByteOrder | None = None) -> str:
    """Decode an 8-hex-char IPv4 address from `/proc/net/{tcp,udp}` into dotted-quad notation."""
    cleaned = hex_ip.strip()
    if len(cleaned) != 8:
        raise ValueError(f"Expected 8 hex characters for IPv4 address, got {hex_ip!r}")
    order: ByteOrder = byteorder if byteorder is not None else _default_byteorder()
    word = int(cleaned, 16)
    raw = word.to_bytes(4, byteorder=order)
    return str(ipaddress.IPv4Address(raw))


def decode_proc_ipv6(hex_ip: str, byteorder: ByteOrder | None = None) -> str:
    """Decode a 32-hex-char IPv6 address from `/proc/net/{tcp6,udp6}` into canonical compressed form."""
    cleaned = hex_ip.strip()
    if len(cleaned) != 32:
        raise ValueError(f"Expected 32 hex characters for IPv6 address, got {hex_ip!r}")
    order: ByteOrder = byteorder if byteorder is not None else _default_byteorder()
    raw_words = [
        int(cleaned[offset : offset + 8], 16).to_bytes(4, byteorder=order)
        for offset in range(0, 32, 8)
    ]
    addr = ipaddress.IPv6Address(b"".join(raw_words))
    if addr.ipv4_mapped is not None:
        return f"::ffff:{addr.ipv4_mapped}"
    return str(addr)


@dataclass(frozen=True)
class RawProcSocket:
    """Parsed kernel socket row from `/proc/net/{tcp,tcp6,udp,udp6}`."""

    transport: Transport
    protocol: str
    ip_version: int
    bind_address: str
    port: int
    state_hex: str
    uid: int
    inode: int


@dataclass(frozen=True)
class ProcProcessInfo:
    """Process metadata read from `/proc/<pid>` with secrets & home paths already scrubbed."""

    pid: int
    ppid: int
    uid: int | None
    comm: str
    cmdline_redacted: str
    had_cli_secret: bool
    rss_mb: float
    uptime_seconds: int
    cwd_display: str
    git_repo: str | None
    git_branch: str | None


def parse_proc_net_table(
    text: str,
    transport: Transport,
    byteorder: ByteOrder | None = None,
) -> list[RawProcSocket]:
    """Parse `/proc/net/{tcp,tcp6,udp,udp6}` text and return listening TCP / bound UDP sockets."""
    order: ByteOrder = byteorder if byteorder is not None else _default_byteorder()
    is_ipv6 = transport in (Transport.TCP6, Transport.UDP6)
    protocol = "udp" if transport in (Transport.UDP, Transport.UDP6) else "tcp"
    ip_version = 6 if is_ipv6 else 4

    results: list[RawProcSocket] = []
    lines = text.splitlines()
    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        cols = stripped.split()
        if len(cols) < 10:
            continue

        local_field = cols[1]
        rem_field = cols[2]
        state_hex = cols[3].upper()

        if ":" not in local_field or ":" not in rem_field:
            continue

        local_ip_hex, local_port_hex = local_field.split(":", 1)
        _, rem_port_hex = rem_field.split(":", 1)

        try:
            local_port = int(local_port_hex, 16)
            rem_port = int(rem_port_hex, 16)
            uid = int(cols[7])
            inode = int(cols[9])
        except ValueError:
            continue

        if local_port <= 0:
            continue

        # TCP_LISTEN == 0x0A; bound unconnected UDP socket in Linux udp.c == 0x07 with rem_port == 0
        if protocol == "tcp":
            if state_hex != "0A":
                continue
        else:
            if state_hex != "07" or rem_port != 0:
                continue

        try:
            bind_address = (
                decode_proc_ipv6(local_ip_hex, byteorder=order)
                if is_ipv6
                else decode_proc_ipv4(local_ip_hex, byteorder=order)
            )
        except ValueError:
            continue

        results.append(
            RawProcSocket(
                transport=transport,
                protocol=protocol,
                ip_version=ip_version,
                bind_address=bind_address,
                port=local_port,
                state_hex=state_hex,
                uid=uid,
                inode=inode,
            )
        )

    return results


def _read_link_target(entry: Path, allow_file_fallback: bool) -> str | None:
    try:
        return os.readlink(entry)
    except OSError:
        if allow_file_fallback and entry.is_file():
            try:
                return entry.read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                return None
        return None


def map_inodes_to_pids(
    proc_root: Path = _REAL_PROC_ROOT,
    target_inodes: set[int] | None = None,
) -> dict[int, int]:
    """Map socket inode numbers to owning PIDs by scanning `<proc_root>/<pid>/fd/*`."""
    allow_fallback = proc_root != _REAL_PROC_ROOT
    wanted = {ino for ino in target_inodes if ino > 0} if target_inodes is not None else None
    if wanted is not None and not wanted:
        return {}

    inode_to_pid: dict[int, int] = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return {}

    pid_dirs: list[tuple[int, Path]] = []
    for entry in entries:
        name = entry.name
        if name.isdigit():
            pid_dirs.append((int(name), entry))
    pid_dirs.sort(key=lambda item: item[0])

    for pid, pid_dir in pid_dirs:
        fd_dir = pid_dir / "fd"
        try:
            fd_entries = list(fd_dir.iterdir())
        except OSError:
            continue

        for fd_entry in fd_entries:
            target = _read_link_target(fd_entry, allow_file_fallback=allow_fallback)
            if not target:
                continue
            match = _SOCKET_INODE_RE.match(target)
            if not match:
                continue
            ino_str = match.group(1) or match.group(2)
            inode = int(ino_str)
            if wanted is not None and inode not in wanted:
                continue
            if inode not in inode_to_pid:
                inode_to_pid[inode] = pid
                if wanted is not None and len(inode_to_pid) >= len(wanted):
                    return inode_to_pid

    return inode_to_pid


def _read_system_uptime(proc_root: Path) -> float | None:
    uptime_file = proc_root / "uptime"
    try:
        raw = uptime_file.read_text(encoding="utf-8", errors="replace").strip()
        first = raw.split()[0]
        return float(first)
    except (OSError, ValueError, IndexError):
        return None


def _get_clk_tck() -> int:
    if hasattr(os, "sysconf"):
        try:
            val = int(os.sysconf("SC_CLK_TCK"))
            if val > 0:
                return val
        except (ValueError, OSError):
            pass
    return 100


def _parse_proc_status(status_text: str) -> tuple[int, int | None, float]:
    """Extract `(ppid, uid, rss_mb)` from `/proc/<pid>/status`."""
    ppid = 0
    uid: int | None = None
    rss_mb = 0.0

    for line in status_text.splitlines():
        if line.startswith("PPid:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                ppid = int(parts[1])
        elif line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                uid = int(parts[1])
        elif line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss_mb = round(int(parts[1]) / 1024.0, 1)

    return (ppid, uid, rss_mb)


def _parse_proc_stat_uptime(
    stat_text: str,
    system_uptime_sec: float | None,
    clk_tck: int,
) -> tuple[int | None, int]:
    """Extract `(ppid_from_stat, uptime_seconds)` from `/proc/<pid>/stat`."""
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return (None, 0)
    after = stat_text[rparen + 1 :].split()
    # Fields after `(comm)`: [0]=state, [1]=ppid, ..., [19]=starttime (field 22 overall)
    ppid_stat: int | None = None
    if len(after) >= 2 and after[1].lstrip("-").isdigit():
        ppid_stat = int(after[1])

    if system_uptime_sec is None or len(after) < 20 or clk_tck <= 0:
        return (ppid_stat, 0)

    try:
        start_ticks = int(after[19])
    except ValueError:
        return (ppid_stat, 0)

    elapsed = int(system_uptime_sec - (start_ticks / float(clk_tck)))
    return (ppid_stat, max(0, elapsed))


def inspect_proc_process(
    pid: int,
    proc_root: Path = _REAL_PROC_ROOT,
    system_uptime_sec: float | None = None,
    clk_tck: int | None = None,
) -> ProcProcessInfo | None:
    """Inspect `/proc/<pid>` safely with immediate secret redaction and path anonymization."""
    pid_dir = proc_root / str(pid)
    if not pid_dir.is_dir():
        return None

    allow_fallback = proc_root != _REAL_PROC_ROOT
    ticks = clk_tck if clk_tck is not None else _get_clk_tck()

    comm = ""
    try:
        comm = (pid_dir / "comm").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        comm = ""

    raw_cmd = ""
    try:
        cmd_bytes = (pid_dir / "cmdline").read_bytes()
        tokens = [part.decode("utf-8", errors="replace") for part in cmd_bytes.split(b"\x00") if part]
        raw_cmd = " ".join(tokens)
    except OSError:
        raw_cmd = ""

    if not comm and raw_cmd:
        comm = raw_cmd.split()[0].rsplit("/", 1)[-1]
    if not comm:
        comm = "unknown"

    cmdline_redacted, had_cli_secret = redact_cmdline(raw_cmd or comm)

    ppid = 0
    uid: int | None = None
    rss_mb = 0.0
    try:
        status_text = (pid_dir / "status").read_text(encoding="utf-8", errors="replace")
        ppid, uid, rss_mb = _parse_proc_status(status_text)
    except OSError:
        pass

    uptime_seconds = 0
    try:
        stat_text = (pid_dir / "stat").read_text(encoding="utf-8", errors="replace")
        ppid_stat, uptime_seconds = _parse_proc_stat_uptime(stat_text, system_uptime_sec, ticks)
        if ppid == 0 and ppid_stat is not None:
            ppid = ppid_stat
    except OSError:
        pass

    cwd_display = ""
    git_repo: str | None = None
    git_branch: str | None = None
    raw_cwd = _read_link_target(pid_dir / "cwd", allow_file_fallback=allow_fallback)
    if raw_cwd:
        git_repo, git_branch = resolve_git_context(Path(raw_cwd))
        cwd_display = anonymize_path(raw_cwd)

    return ProcProcessInfo(
        pid=pid,
        ppid=ppid,
        uid=uid,
        comm=comm,
        cmdline_redacted=cmdline_redacted,
        had_cli_secret=had_cli_secret,
        rss_mb=rss_mb,
        uptime_seconds=uptime_seconds,
        cwd_display=cwd_display,
        git_repo=git_repo,
        git_branch=git_branch,
    )


def build_proc_ancestry(
    pid: int,
    proc_root: Path = _REAL_PROC_ROOT,
    cache: dict[int, ProcProcessInfo | None] | None = None,
    system_uptime_sec: float | None = None,
    clk_tck: int | None = None,
    max_depth: int = 16,
) -> tuple[AncestorNode, ...]:
    """Walk `PPid` up to PID 1 and return top-down `(root_ancestor, ..., listener_self)`."""
    proc_cache: dict[int, ProcProcessInfo | None] = cache if cache is not None else {}
    chain_reversed: list[AncestorNode] = []
    visited: set[int] = set()
    current_pid = pid

    for _ in range(max_depth):
        if current_pid <= 0 or current_pid in visited:
            break
        visited.add(current_pid)

        if current_pid not in proc_cache:
            proc_cache[current_pid] = inspect_proc_process(
                current_pid,
                proc_root=proc_root,
                system_uptime_sec=system_uptime_sec,
                clk_tck=clk_tck,
            )
        info = proc_cache[current_pid]
        if info is None:
            if current_pid == 1:
                chain_reversed.append(AncestorNode(pid=1, comm="init", cmdline_redacted="init"))
            break

        chain_reversed.append(
            AncestorNode(
                pid=info.pid,
                comm=info.comm,
                cmdline_redacted=info.cmdline_redacted,
            )
        )
        if current_pid == 1 or info.ppid <= 0:
            break
        current_pid = info.ppid

    chain_reversed.reverse()
    return tuple(chain_reversed)


def collect_linux_listeners(
    proc_root: Path = _REAL_PROC_ROOT,
    byteorder: ByteOrder | None = None,
) -> tuple[PortListener, ...]:
    """Collect all listening TCP and bound UDP ports from `<proc_root>/net/{tcp,tcp6,udp,udp6}`."""
    net_dir = proc_root / "net"
    table_specs: tuple[tuple[str, Transport], ...] = (
        ("tcp", Transport.TCP),
        ("tcp6", Transport.TCP6),
        ("udp", Transport.UDP),
        ("udp6", Transport.UDP6),
    )

    raw_sockets: list[RawProcSocket] = []
    for filename, transport in table_specs:
        table_path = net_dir / filename
        try:
            content = table_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        raw_sockets.extend(parse_proc_net_table(content, transport=transport, byteorder=byteorder))

    if not raw_sockets:
        return ()

    target_inodes = {sock.inode for sock in raw_sockets if sock.inode > 0}
    inode_to_pid = map_inodes_to_pids(proc_root=proc_root, target_inodes=target_inodes)
    system_uptime_sec = _read_system_uptime(proc_root)
    clk_tck = _get_clk_tck()
    proc_cache: dict[int, ProcProcessInfo | None] = {}

    seen_keys: set[tuple[str, int, str, int, int | None]] = set()
    listeners: list[PortListener] = []

    for sock in raw_sockets:
        pid = inode_to_pid.get(sock.inode)
        dedup_key = (sock.protocol, sock.ip_version, sock.bind_address, sock.port, pid)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        info: ProcProcessInfo | None = None
        ancestry: tuple[AncestorNode, ...] = ()
        if pid is not None:
            if pid not in proc_cache:
                proc_cache[pid] = inspect_proc_process(
                    pid,
                    proc_root=proc_root,
                    system_uptime_sec=system_uptime_sec,
                    clk_tck=clk_tck,
                )
            info = proc_cache[pid]
            ancestry = build_proc_ancestry(
                pid,
                proc_root=proc_root,
                cache=proc_cache,
                system_uptime_sec=system_uptime_sec,
                clk_tck=clk_tck,
            )

        effective_uid = info.uid if (info is not None and info.uid is not None) else sock.uid
        process_name = info.comm if info is not None else "unknown"
        cmdline_redacted = info.cmdline_redacted if info is not None else ""
        had_cli_secret = info.had_cli_secret if info is not None else False
        rss_mb = info.rss_mb if info is not None else 0.0
        uptime_seconds = info.uptime_seconds if info is not None else 0
        cwd_display = info.cwd_display if info is not None else ""
        git_repo = info.git_repo if info is not None else None
        git_branch = info.git_branch if info is not None else None
        ppid = info.ppid if info is not None else None

        stack_name, stack_category, is_user_workload = classify_stack(
            process_name=process_name,
            cmdline=cmdline_redacted,
            port=sock.port,
        )
        is_orphan = detect_is_orphan(
            pid=pid,
            ppid=ppid,
            uid=effective_uid,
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
                pid=pid,
                process_name=process_name,
                cmdline_redacted=cmdline_redacted,
                had_cli_secret=had_cli_secret,
                uid=effective_uid,
                is_root=(effective_uid == 0),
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
