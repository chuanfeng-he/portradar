"""Standards-compliant, strictly read-only `stdio` Model Context Protocol (MCP) server."""

from __future__ import annotations

import json
import sys
from typing import BinaryIO, Literal

from portradar.auditor import explain_owner
from portradar.collectors.live import capture_snapshot
from portradar.config import RadarConfig
from portradar.models import BindScope, Severity, StackCategory

PROTOCOL_VERSION = "2024-11-05"
FramingMode = Literal["jsonl", "content_length"]

MCP_TOOLS_SCHEMA: list[dict[str, object]] = [
    {
        "name": "port_list_listeners",
        "description": (
            "List active local listening TCP and bound UDP ports with owning process, "
            "stack classification, anonymized working directory, Git repo/branch, and exposure scope."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {
                    "type": "string",
                    "enum": [
                        "all",
                        "exposed",
                        "loopback",
                        "wildcard_public",
                        "lan_interface",
                        "link_local",
                    ],
                    "default": "all",
                    "description": "Filter listeners by bind perimeter scope.",
                },
                "category": {
                    "type": "string",
                    "enum": [c.value for c in StackCategory],
                    "description": "Optional stack category filter (ai_llm, web_dev, database, infra_proxy, system, custom).",
                },
                "port": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65535,
                    "description": "Optional specific port number filter.",
                },
                "demo": {
                    "type": "boolean",
                    "default": False,
                    "description": "Inspect the built-in synthetic 11-listener demo workstation snapshot.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "port_explain_owner",
        "description": (
            "Answer 'Why is this port or PID running?' with the full PID 1 -> listener process "
            "ancestry tree, Git repository & branch, memory/uptime, security findings, and "
            "read-only copyable rebind / graceful stop hints."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "port": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65535,
                    "description": "Target local port number to explain.",
                },
                "pid": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Target process ID (or ancestor PID) to explain.",
                },
                "demo": {
                    "type": "boolean",
                    "default": False,
                    "description": "Query the synthetic demo workstation snapshot.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "port_audit_exposure",
        "description": (
            "Run PRAD001–PRAD008 network exposure & process-hygiene checks (wildcard 0.0.0.0 DBs/LLMs, "
            "root dev servers, plaintext CLI secrets, orphaned PID-1 dev servers, port drift, high RSS) "
            "and return the 0–100 Network Hygiene Scorecard."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_severity": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low"],
                    "default": "low",
                    "description": "Minimum finding severity threshold to include.",
                },
                "demo": {
                    "type": "boolean",
                    "default": False,
                    "description": "Audit the synthetic demo workstation snapshot.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "port_check_availability",
        "description": (
            "Check which candidate ports are free versus occupied on the machine, report who holds "
            "any occupied port, and suggest the next available contiguous port."
        ),
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "ports": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "minItems": 1,
                    "description": "List of candidate port numbers to check.",
                },
                "demo": {
                    "type": "boolean",
                    "default": False,
                    "description": "Check availability against the synthetic demo snapshot.",
                },
            },
            "required": ["ports"],
            "additionalProperties": False,
        },
    },
]


def _tool_result(payload: dict[str, object], is_error: bool = False) -> dict[str, object]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2),
            }
        ],
        "structuredContent": payload,
        "isError": is_error,
    }


def dispatch_mcp_tool(
    name: str,
    arguments: dict[str, object],
    default_demo: bool = False,
    config: RadarConfig | None = None,
) -> dict[str, object]:
    """Execute one of PortRadar's 4 strictly read-only MCP tools."""
    use_demo = bool(arguments.get("demo", default_demo))

    if name == "port_list_listeners":
        snap = capture_snapshot(demo=use_demo, config=config)
        scope_arg = str(arguments.get("scope", "all")).lower()
        cat_arg = arguments.get("category")
        port_arg = arguments.get("port")

        items = list(snap.listeners)
        if scope_arg == "exposed":
            items = [x for x in items if x.is_exposed]
        elif scope_arg != "all":
            valid_scopes = {s.value for s in BindScope}
            if scope_arg not in valid_scopes:
                return _tool_result({"error": f"Invalid scope: {scope_arg!r}"}, is_error=True)
            items = [x for x in items if x.bind_scope.value == scope_arg]

        if isinstance(cat_arg, str) and cat_arg:
            valid_cats = {c.value for c in StackCategory}
            if cat_arg not in valid_cats:
                return _tool_result({"error": f"Invalid category: {cat_arg!r}"}, is_error=True)
            items = [x for x in items if x.stack_category.value == cat_arg]

        if port_arg is not None:
            if not isinstance(port_arg, int) or isinstance(port_arg, bool) or not (1 <= port_arg <= 65535):
                return _tool_result({"error": "port must be an integer in 1..65535"}, is_error=True)
            items = [x for x in items if x.port == port_arg]

        return _tool_result(
            {
                "is_demo": snap.is_demo,
                "platform_name": snap.platform_name,
                "count": len(items),
                "listeners": [x.to_dict() for x in items],
            }
        )

    if name == "port_explain_owner":
        port_val = arguments.get("port")
        pid_val = arguments.get("pid")
        q_port: int | None = None
        q_pid: int | None = None

        if port_val is not None:
            if not isinstance(port_val, int) or isinstance(port_val, bool) or not (1 <= port_val <= 65535):
                return _tool_result({"error": "port must be an integer in 1..65535"}, is_error=True)
            q_port = port_val

        if pid_val is not None:
            if not isinstance(pid_val, int) or isinstance(pid_val, bool) or pid_val < 1:
                return _tool_result({"error": "pid must be a positive integer"}, is_error=True)
            q_pid = pid_val

        if q_port is None and q_pid is None:
            return _tool_result(
                {"error": "Provide at least one of 'port' or 'pid' to port_explain_owner."},
                is_error=True,
            )

        snap = capture_snapshot(demo=use_demo, config=config)
        explanation = explain_owner(snap, port=q_port, pid=q_pid)
        return _tool_result(explanation)

    if name == "port_audit_exposure":
        min_sev_raw = str(arguments.get("min_severity", "low")).lower()
        try:
            threshold = Severity(min_sev_raw)
        except ValueError:
            return _tool_result(
                {"error": f"Invalid min_severity {min_sev_raw!r}; expected critical|high|medium|low."},
                is_error=True,
            )

        snap = capture_snapshot(demo=use_demo, config=config)
        filtered_findings = [
            f.to_dict() for f in snap.findings if f.severity.meets_threshold(threshold)
        ]
        snap_dict = snap.to_dict()
        return _tool_result(
            {
                "is_demo": snap.is_demo,
                "platform_name": snap.platform_name,
                "score": snap.score,
                "grade": snap.grade,
                "min_severity": threshold.value,
                "findings_count": len(filtered_findings),
                "summary": snap_dict["summary"],
                "findings": filtered_findings,
            }
        )

    if name == "port_check_availability":
        ports_raw = arguments.get("ports")
        if not isinstance(ports_raw, list) or not ports_raw:
            return _tool_result(
                {"error": "'ports' must be a non-empty list of integers between 1 and 65535."},
                is_error=True,
            )
        requested_ports: list[int] = []
        for entry in ports_raw:
            if not isinstance(entry, int) or isinstance(entry, bool) or not (1 <= entry <= 65535):
                return _tool_result(
                    {"error": f"Invalid port number {entry!r}; expected integer in 1..65535."},
                    is_error=True,
                )
            requested_ports.append(entry)

        snap = capture_snapshot(demo=use_demo, config=config)
        owners_by_port: dict[int, list[dict[str, object]]] = {}
        for item in snap.listeners:
            owners_by_port.setdefault(item.port, []).append(
                {
                    "pid": item.pid,
                    "process_name": item.process_name,
                    "stack_name": item.stack_name,
                    "endpoint": item.endpoint_display,
                    "git_display": item.git_display,
                }
            )

        free_ports: list[int] = []
        occupied_ports: list[int] = []
        per_port: list[dict[str, object]] = []
        for p_num in requested_ports:
            holders = owners_by_port.get(p_num, [])
            is_free = len(holders) == 0
            if is_free:
                free_ports.append(p_num)
            else:
                occupied_ports.append(p_num)
            per_port.append(
                {
                    "port": p_num,
                    "available": is_free,
                    "owners": holders,
                }
            )

        # Find first free port among requested, or next available contiguous port after max(requested)
        if free_ports:
            next_available: int | None = free_ports[0]
        else:
            candidate = max(requested_ports) + 1
            next_available = None
            while candidate <= 65535:
                if candidate not in owners_by_port:
                    next_available = candidate
                    break
                candidate += 1

        next_after_max: int | None = None
        probe = max(requested_ports) + 1
        while probe <= 65535:
            if probe not in owners_by_port:
                next_after_max = probe
                break
            probe += 1

        return _tool_result(
            {
                "is_demo": snap.is_demo,
                "checked_ports": requested_ports,
                "free_ports": free_ports,
                "occupied_ports": occupied_ports,
                "next_available_port": next_available,
                "next_contiguous_port_after_range": next_after_max,
                "results": per_port,
            }
        )

    return _tool_result({"error": f"Unknown tool {name!r}."}, is_error=True)


def handle_jsonrpc_request(
    request: dict[str, object],
    server_version: str = "0.1.1",
    default_demo: bool = False,
    config: RadarConfig | None = None,
) -> dict[str, object] | None:
    """Process a single JSON-RPC 2.0 request or notification and return an optional response."""
    method = request.get("method")
    has_id = "id" in request
    req_id = request.get("id")

    if not isinstance(method, str):
        if not has_id:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing string 'method'."},
        }

    # Notifications (no id) must not emit responses
    if not has_id:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": "portradar",
                    "version": server_version,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": MCP_TOOLS_SCHEMA},
        }

    if method == "tools/call":
        params = request.get("params")
        if not isinstance(params, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object."},
            }
        tool_name = params.get("name")
        raw_args = params.get("arguments", {})
        if not isinstance(tool_name, str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool 'name'."},
            }
        if raw_args is None:
            raw_args = {}
        if not isinstance(raw_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object."},
            }
        known_names = {t["name"] for t in MCP_TOOLS_SCHEMA}
        if tool_name not in known_names:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}."},
            }
        result_obj = dispatch_mcp_tool(
            name=tool_name,
            arguments=raw_args,
            default_demo=default_demo,
            config=config,
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result_obj,
        }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method!r}."},
    }


def read_framed_message(stream: BinaryIO) -> tuple[dict[str, object] | None, FramingMode, bool]:
    """Read one JSON-RPC message supporting both JSONL and `Content-Length` framing.

    Returns `(parsed_dict_or_none, framing_mode, parse_error_flag)`.
    `(None, _, False)` indicates clean EOF.
    """
    while True:
        first_line = stream.readline()
        if not first_line:
            return (None, "jsonl", False)

        stripped = first_line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            parts = stripped.split(b":", 1)
            try:
                content_length = int(parts[1].strip())
            except ValueError:
                return (None, "content_length", True)

            # Consume remaining HTTP-style headers until blank line
            while True:
                hdr_line = stream.readline()
                if not hdr_line or hdr_line in (b"\r\n", b"\n"):
                    break

            body = b""
            remaining = content_length
            while remaining > 0:
                chunk = stream.read(remaining)
                if not chunk:
                    break
                body += chunk
                remaining -= len(chunk)

            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return (None, "content_length", True)
            if not isinstance(parsed, dict):
                return (None, "content_length", True)
            return (parsed, "content_length", False)

        # Newline-delimited JSON-RPC (JSONL)
        try:
            parsed = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return (None, "jsonl", True)
        if not isinstance(parsed, dict):
            return (None, "jsonl", True)
        return (parsed, "jsonl", False)


def write_framed_message(
    stream: BinaryIO,
    payload: dict[str, object],
    framing: FramingMode,
) -> None:
    """Write one JSON-RPC message using the caller's framing style."""
    if framing == "content_length":
        body = json.dumps(payload).encode("utf-8")
        header = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        stream.write(header + body)
    else:
        line = (json.dumps(payload) + "\n").encode("utf-8")
        stream.write(line)
    stream.flush()


def serve_mcp_stdio(
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    server_version: str = "0.1.1",
    default_demo: bool = False,
    config: RadarConfig | None = None,
) -> None:
    """Run the synchronous `stdio` JSON-RPC 2.0 MCP event loop until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout.buffer

    while True:
        msg, framing, had_parse_error = read_framed_message(in_stream)
        if had_parse_error:
            err_resp: dict[str, object] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: malformed JSON-RPC payload."},
            }
            write_framed_message(out_stream, err_resp, framing)
            continue

        if msg is None:
            break

        response = handle_jsonrpc_request(
            msg,
            server_version=server_version,
            default_demo=default_demo,
            config=config,
        )
        if response is not None:
            write_framed_message(out_stream, response, framing)
