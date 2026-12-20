"""Integration tests for Web Studio HTTP server, dual-framing MCP server, CLI, and live privacy."""

from __future__ import annotations

import getpass
import io
import json
import threading
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from portradar.cli import main
from portradar.collectors.live import capture_snapshot
from portradar.mcp_server import (
    PROTOCOL_VERSION,
    read_framed_message,
    serve_mcp_stdio,
    write_framed_message,
)
from portradar.web import create_radar_server


def test_web_flight_deck_endpoints_and_security_headers() -> None:
    server = create_radar_server(host="127.0.0.1", port=0, demo=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    try:
        # 1. GET / HTML Flight-Deck
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            assert resp.status == 200
            html_body = resp.read().decode("utf-8")
            assert "PortRadar Flight-Deck" in html_body
            assert resp.headers.get("X-Content-Type-Options") == "nosniff"
            assert "default-src 'none'" in (resp.headers.get("Content-Security-Policy") or "")

        # 2. GET /api/health
        with urllib.request.urlopen(f"{base}/api/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["read_only"] is True
            assert health["demo"] is True

        # 3. GET /api/snapshot
        with urllib.request.urlopen(f"{base}/api/snapshot", timeout=5) as resp:
            snap = json.loads(resp.read().decode("utf-8"))
            assert snap["is_demo"] is True
            assert len(snap["listeners"]) == 11

        # 4. GET /api/why/8000 -> 200
        with urllib.request.urlopen(f"{base}/api/why/8000", timeout=5) as resp:
            why = json.loads(resp.read().decode("utf-8"))
            assert why["found"] is True
            assert why["listeners"][0]["listener"]["git_repo"] == "agent-gateway"

        # 5. GET /api/why/64999 -> 404
        with pytest.raises(urllib.error.HTTPError) as exc_404:
            urllib.request.urlopen(f"{base}/api/why/64999", timeout=5)
        assert exc_404.value.code == 404
        exc_404.value.close()

        # 6. GET /api/radar.svg -> valid XML SVG
        with urllib.request.urlopen(f"{base}/api/radar.svg", timeout=5) as resp:
            svg_raw = resp.read().decode("utf-8")
            ET.fromstring(svg_raw)

        # 7. POST /api/snapshot -> 405 strictly read-only
        post_req = urllib.request.Request(f"{base}/api/snapshot", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_405:
            urllib.request.urlopen(post_req, timeout=5)
        assert exc_405.value.code == 405
        exc_405.value.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_mcp_server_jsonl_framing_all_four_tools() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "port_list_listeners",
                "arguments": {"scope": "exposed", "demo": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "port_explain_owner",
                "arguments": {"port": 8000, "demo": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "port_audit_exposure",
                "arguments": {"min_severity": "critical", "demo": True},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "port_check_availability",
                "arguments": {"ports": [5173, 5174, 5175], "demo": True},
            },
        },
    ]

    in_buf = io.BytesIO(
        "".join(json.dumps(req) + "\n" for req in requests).encode("utf-8")
    )
    out_buf = io.BytesIO()
    serve_mcp_stdio(stdin=in_buf, stdout=out_buf)

    lines = [line for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
    # Notification produces no response -> 6 responses for 6 requests with id
    assert len(lines) == 6
    responses = {msg["id"]: msg for msg in (json.loads(line) for line in lines)}

    assert responses[1]["result"]["protocolVersion"] == PROTOCOL_VERSION
    tool_names = [t["name"] for t in responses[2]["result"]["tools"]]
    assert tool_names == [
        "port_list_listeners",
        "port_explain_owner",
        "port_audit_exposure",
        "port_check_availability",
    ]

    exposed_res = responses[3]["result"]["structuredContent"]
    assert exposed_res["count"] == 3

    why_res = responses[4]["result"]["structuredContent"]
    assert why_res["found"] is True
    assert why_res["listeners"][0]["graceful_stop_command"] == "kill -15 4822"

    audit_res = responses[5]["result"]["structuredContent"]
    assert audit_res["findings_count"] == 2
    assert {f["rule_id"] for f in audit_res["findings"]} == {"PRAD001", "PRAD002"}

    avail_res = responses[6]["result"]["structuredContent"]
    assert avail_res["free_ports"] == []
    assert avail_res["occupied_ports"] == [5173, 5174, 5175]
    assert avail_res["next_available_port"] == 5176


def test_mcp_server_content_length_framing_and_errors() -> None:
    in_buf = io.BytesIO()
    write_framed_message(
        in_buf,
        {"jsonrpc": "2.0", "id": 10, "method": "initialize"},
        framing="content_length",
    )
    write_framed_message(
        in_buf,
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "port_check_availability",
                "arguments": {"ports": [8080], "demo": True},
            },
        },
        framing="content_length",
    )
    write_framed_message(
        in_buf,
        {"jsonrpc": "2.0", "id": 12, "method": "unknown/method"},
        framing="content_length",
    )
    write_framed_message(
        in_buf,
        {
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        },
        framing="content_length",
    )

    in_buf.seek(0)
    out_buf = io.BytesIO()
    serve_mcp_stdio(stdin=in_buf, stdout=out_buf)

    out_buf.seek(0)
    collected: dict[int, dict[str, object]] = {}
    while True:
        msg, mode, err = read_framed_message(out_buf)
        assert err is False
        if msg is None:
            break
        assert mode == "content_length"
        req_id = msg.get("id")
        if isinstance(req_id, int):
            collected[req_id] = msg

    assert set(collected) == {10, 11, 12, 13}
    avail = collected[11]["result"]
    assert isinstance(avail, dict)
    structured = avail["structuredContent"]
    assert isinstance(structured, dict)
    assert structured["free_ports"] == [8080]
    assert structured["next_available_port"] == 8080

    err_12 = collected[12]["error"]
    assert isinstance(err_12, dict)
    assert err_12["code"] == -32601

    err_13 = collected[13]["error"]
    assert isinstance(err_13, dict)
    assert err_13["code"] == -32602


def test_cli_end_to_end_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    # Default invocation without subcommand (`portradar --demo --json`)
    rc_default = main(["--demo", "--json"])
    assert rc_default == 0
    snap_json = json.loads(capsys.readouterr().out)
    assert len(snap_json["listeners"]) == 11

    # `why` by port and by PID
    assert main(["why", "8000", "--demo", "--no-color"]) == 0
    why_out = capsys.readouterr().out
    assert "agent-gateway (main)" in why_out

    assert main(["why", "4822", "--pid", "--demo", "--json"]) == 0
    why_pid_json = json.loads(capsys.readouterr().out)
    assert why_pid_json["matched_by"] == "pid"

    assert main(["why", "64999", "--demo", "--no-color"]) == 1
    capsys.readouterr()

    # `audit` exit codes with `--fail-on`
    sarif_file = tmp_path / "report.sarif"
    assert main(["audit", "--demo", "--format", "sarif", "--fail-on", "critical", "-o", str(sarif_file)]) == 1
    assert sarif_file.is_file()
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main(["audit", "--demo", "--fail-on", "none", "--no-color"]) == 0
    capsys.readouterr()

    # `svg` radar + badge file generation
    radar_svg = tmp_path / "radar.svg"
    badge_svg = tmp_path / "badge.svg"
    assert main(["svg", "--demo", "-o", str(radar_svg), "--badge", str(badge_svg)]) == 0
    ET.fromstring(radar_svg.read_text(encoding="utf-8"))
    ET.fromstring(badge_svg.read_text(encoding="utf-8"))

    # `demo` showcase command
    assert main(["demo", "--no-color"]) == 0
    demo_out = capsys.readouterr().out
    assert "PortRadar" in demo_out


def test_live_local_scan_never_leaks_os_username(capsys: pytest.CaptureFixture[str]) -> None:
    live_snap = capture_snapshot(demo=False)
    serialized = json.dumps(live_snap.to_dict())

    assert main(["scan", "--no-color"]) == 0
    term_out = capsys.readouterr().out

    current_user = getpass.getuser().strip()
    generic_skip = {"root", "user", "runner", "runneradmin", "ubuntu", "admin", "vscode", "docker"}
    if len(current_user) >= 3 and current_user.lower() not in generic_skip:
        assert current_user.lower() not in serialized.lower()
        assert current_user.lower() not in term_out.lower()
