"""Cross-OS deterministic unit tests for Linux `/proc`, macOS/BSD `lsof`, and Windows `netstat`."""

from __future__ import annotations

from pathlib import Path

from portradar.collectors.bsd_lsof import (
    assemble_bsd_listeners,
    parse_lsof_field_output,
    parse_ps_etime,
)
from portradar.collectors.git_context import resolve_git_context
from portradar.collectors.linux_proc import (
    collect_linux_listeners,
    decode_proc_ipv4,
    decode_proc_ipv6,
    parse_proc_net_table,
)
from portradar.collectors.live import parse_ss_fallback
from portradar.collectors.win_netstat import (
    assemble_win_listeners,
    parse_netstat_ano,
    parse_tasklist_csv,
)
from portradar.models import BindScope, StackCategory, Transport


def test_decode_proc_ipv4_little_and_big_endian() -> None:
    assert decode_proc_ipv4("0100007F", byteorder="little") == "127.0.0.1"
    assert decode_proc_ipv4("7F000001", byteorder="big") == "127.0.0.1"
    assert decode_proc_ipv4("00000000", byteorder="little") == "0.0.0.0"
    assert decode_proc_ipv4("0A0200C0", byteorder="little") == "192.0.2.10"
    assert decode_proc_ipv4("C000020A", byteorder="big") == "192.0.2.10"


def test_decode_proc_ipv6_little_and_big_endian() -> None:
    assert decode_proc_ipv6("00000000000000000000000001000000", byteorder="little") == "::1"
    assert decode_proc_ipv6("00000000000000000000000000000001", byteorder="big") == "::1"
    assert decode_proc_ipv6("00000000000000000000000000000000", byteorder="little") == "::"
    assert (
        decode_proc_ipv6("0000000000000000FFFF00000100007F", byteorder="little")
        == "::ffff:127.0.0.1"
    )


def test_parse_proc_net_tcp_and_udp_filtering() -> None:
    tcp_sample = "\n".join(
        [
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
            "   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55100 1 0000000000000000 100 0 0 10 0",
            "   1: 0100007F:1F40 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 55101 1 0000000000000000 20 4 30 10 -1",
            "   2: 00000000:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55200 1 0000000000000000 100 0 0 10 0",
        ]
    )
    tcp_rows = parse_proc_net_table(tcp_sample, Transport.TCP, byteorder="little")
    assert len(tcp_rows) == 2
    assert tcp_rows[0].bind_address == "127.0.0.1"
    assert tcp_rows[0].port == 8000
    assert tcp_rows[0].inode == 55100
    assert tcp_rows[1].bind_address == "0.0.0.0"
    assert tcp_rows[1].port == 11434

    udp_sample = "\n".join(
        [
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops",
            "   0: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 18200 2 0000000000000000 0",
            "   1: 0100007F:D120 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 18201 2 0000000000000000 0",
        ]
    )
    udp_rows = parse_proc_net_table(udp_sample, Transport.UDP, byteorder="little")
    assert len(udp_rows) == 1
    assert udp_rows[0].bind_address == "127.0.0.53"
    assert udp_rows[0].port == 53


def test_resolve_git_context_standard_and_worktree(tmp_path: Path) -> None:
    repo_dir = tmp_path / "agent-gateway"
    sub_dir = repo_dir / "services" / "api"
    git_dir = repo_dir / ".git"
    sub_dir.mkdir(parents=True)
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/feat/radar-ui\n", encoding="utf-8")

    repo, branch = resolve_git_context(sub_dir)
    assert repo == "agent-gateway"
    assert branch == "feat/radar-ui"

    # Detached HEAD commit
    (git_dir / "HEAD").write_text("9f8e7d6c5b4a3210fedcba9876543210abcdef12\n", encoding="utf-8")
    repo_det, branch_det = resolve_git_context(repo_dir)
    assert repo_det == "agent-gateway"
    assert branch_det == "detached@9f8e7d6"

    # Worktree `.git` pointer file
    wt_gitdir = tmp_path / "bare.git" / "worktrees" / "wt1"
    wt_gitdir.mkdir(parents=True)
    (wt_gitdir / "HEAD").write_text("ref: refs/heads/hotfix/socket\n", encoding="utf-8")
    wt_checkout = tmp_path / "billing-wt"
    wt_checkout.mkdir()
    (wt_checkout / ".git").write_text(f"gitdir: {wt_gitdir}\n", encoding="utf-8")
    wt_repo, wt_branch = resolve_git_context(wt_checkout)
    assert wt_repo == "billing-wt"
    assert wt_branch == "hotfix/socket"


def test_synthetic_linux_proc_root_end_to_end(tmp_path: Path) -> None:
    fake_proc = tmp_path / "proc"
    (fake_proc / "net").mkdir(parents=True)
    (fake_proc / "uptime").write_text("10000.00 38000.00\n", encoding="utf-8")

    repo_root = tmp_path / "my-fastapi-service"
    (repo_root / ".git").mkdir(parents=True)
    (repo_root / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    # Listening TCP socket on 127.0.0.1:8000 (inode 77001)
    (fake_proc / "net" / "tcp").write_text(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 77001 1 00000000 100 0 0 10 0\n",
        encoding="utf-8",
    )

    def _make_proc(
        pid: int,
        ppid: int,
        comm: str,
        cmdline: str,
        rss_kb: int = 40960,
        start_ticks: int = 500000,
        cwd_path: Path | None = None,
        inodes: tuple[int, ...] = (),
    ) -> None:
        pdir = fake_proc / str(pid)
        (pdir / "fd").mkdir(parents=True)
        (pdir / "comm").write_text(f"{comm}\n", encoding="utf-8")
        (pdir / "cmdline").write_bytes(cmdline.replace(" ", "\x00").encode("utf-8") + b"\x00")
        (pdir / "status").write_text(
            f"Name:\t{comm}\nPPid:\t{ppid}\nUid:\t1000\t1000\t1000\t1000\nVmRSS:\t{rss_kb} kB\n",
            encoding="utf-8",
        )
        stat_fields = ["S", str(ppid)] + ["0"] * 17 + [str(start_ticks), "0", "0"]
        (pdir / "stat").write_text(f"{pid} ({comm}) " + " ".join(stat_fields) + "\n", encoding="utf-8")
        if cwd_path is not None:
            (pdir / "cwd").write_text(str(cwd_path), encoding="utf-8")
        for idx, ino in enumerate(inodes, start=3):
            (pdir / "fd" / str(idx)).write_text(f"socket:[{ino}]", encoding="utf-8")

    secret_arg = "superSec" + "retToken123"
    _make_proc(1, 0, "systemd", "/sbin/init")
    _make_proc(500, 1, "tmux", "tmux new -s work")
    _make_proc(
        900,
        500,
        "uvicorn",
        f"uvicorn app:app --port 8000 --api-key={secret_arg}",
        rss_kb=204800,
        cwd_path=repo_root,
        inodes=(77001,),
    )

    listeners = collect_linux_listeners(proc_root=fake_proc, byteorder="little")
    assert len(listeners) == 1
    item = listeners[0]
    assert item.port == 8000
    assert item.bind_scope == BindScope.LOOPBACK
    assert item.pid == 900
    assert item.stack_name == "FastAPI / Uvicorn"
    assert item.had_cli_secret is True
    assert secret_arg not in item.cmdline_redacted
    assert item.git_repo == "my-fastapi-service"
    assert item.git_branch == "main"
    assert [n.comm for n in item.ancestry] == ["systemd", "tmux", "uvicorn"]
    assert item.rss_mb == 200.0


def test_parse_ss_fallback_output() -> None:
    ss_out = "\n".join(
        [
            'tcp   LISTEN 0      4096         0.0.0.0:11434      0.0.0.0:*    users:(("ollama",pid=3412,fd=3))',
            'tcp   LISTEN 0      128            [::1]:5173          [::]:*    users:(("node",pid=8100,fd=19))',
            'udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*    users:(("systemd-resolve",pid=610,fd=13))',
        ]
    )
    items = parse_ss_fallback(ss_out)
    assert [x.port for x in items] == [53, 5173, 11434]
    assert items[2].stack_name == "Ollama LLM"
    assert items[2].bind_scope == BindScope.WILDCARD_PUBLIC


def test_parse_ps_etime_variants() -> None:
    assert parse_ps_etime("42") == 42
    assert parse_ps_etime("05:10") == 310
    assert parse_ps_etime("02:00:05") == 7205
    assert parse_ps_etime("2-01:00:00") == 176400


def test_bsd_lsof_and_ps_assembly(tmp_path: Path) -> None:
    repo = tmp_path / "checkout-web"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "HEAD").write_text("ref: refs/heads/dev\n", encoding="utf-8")

    lsof_sample = "\n".join(
        [
            "p1",
            "claunchd",
            "u0",
            "p4410",
            "colllama",
            "u501",
            "f3",
            "tIPv4",
            "PTCP",
            "n*:11434",
            "TST=LISTEN",
            "p5520",
            "cnode",
            "u501",
            "f22",
            "tIPv6",
            "PTCP",
            "n[::1]:5173",
            "TST=LISTEN",
            "f23",
            "tIPv6",
            "PTCP",
            "n[::1]:5173->[::1]:59100",
            "TST=ESTABLISHED",
        ]
    )
    ps_sample = "\n".join(
        [
            "    1     0     0   20480 5-00:00:00 /sbin/launchd /sbin/launchd",
            " 4410     1   501 1638400   03:10:00 ollama ollama serve",
            " 5520     1   501  256000      45:10 node node ./node_modules/.bin/vite --port 5173",
        ]
    )

    parsed_socks = parse_lsof_field_output(lsof_sample)
    assert len(parsed_socks) == 2

    listeners = assemble_bsd_listeners(
        lsof_sample,
        ps_sample,
        cwd_by_pid={5520: str(repo)},
    )
    assert len(listeners) == 2
    vite = listeners[0]
    ollama = listeners[1]

    assert vite.port == 5173
    assert vite.bind_scope == BindScope.LOOPBACK
    assert vite.is_orphan is True
    assert vite.git_display == "checkout-web (dev)"

    assert ollama.port == 11434
    assert ollama.bind_address == "0.0.0.0"
    assert ollama.bind_scope == BindScope.WILDCARD_PUBLIC
    assert ollama.stack_category == StackCategory.AI_LLM
    assert ollama.rss_mb == 1600.0


def test_windows_netstat_and_tasklist_assembly() -> None:
    netstat_sample = "\n".join(
        [
            "Active Connections",
            "",
            "  Proto  Local Address          Foreign Address        State           PID",
            "  TCP    0.0.0.0:6379           0.0.0.0:0              LISTENING       4320",
            "  TCP    127.0.0.1:8000         0.0.0.0:0              LISTENING       8840",
            "  TCP    127.0.0.1:8000         127.0.0.1:52110        ESTABLISHED     8840",
            "  TCP    [::]:11434             [::]:0                 LISTENING       9120",
            "  UDP    127.0.0.1:5353         *:*                                    2210",
            "  UDP    127.0.0.1:55001        127.0.0.1:53                           2210",
        ]
    )
    tasklist_sample = "\n".join(
        [
            '"redis-server.exe","4320","Services","0","65,536 K"',
            '"uvicorn.exe","8840","Console","1","184,320 K"',
            '"ollama.exe","9120","Console","1","2,097,152 K"',
            '"mdnsresponder.exe","2210","Services","0","12,288 K"',
        ]
    )
    socks = parse_netstat_ano(netstat_sample)
    assert len(socks) == 4
    tasks = parse_tasklist_csv(tasklist_sample)
    assert tasks[9120].rss_mb == 2048.0

    tok = "myApi" + "SecretKey99"
    listeners = assemble_win_listeners(
        netstat_sample,
        tasklist_sample,
        cmdline_by_pid={8840: f"uvicorn.exe app:app --api-key={tok}"},
    )
    assert [x.port for x in listeners] == [5353, 6379, 8000, 11434]
    by_port = {x.port: x for x in listeners}
    assert by_port[6379].stack_name == "Redis"
    assert by_port[6379].bind_scope == BindScope.WILDCARD_PUBLIC
    assert by_port[8000].had_cli_secret is True
    assert tok not in by_port[8000].cmdline_redacted
    assert by_port[11434].ip_version == 6
    assert by_port[11434].bind_scope == BindScope.WILDCARD_PUBLIC
