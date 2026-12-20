<div align="center">

# PortRadar (`portradar`)

**Local Port, Listening Socket, Process-Ancestry & Exposure Radar**  
*Zero-Dependency Python CLI · Live Dark-Glass Web Studio · Read-Safe MCP Server*

[![Hygiene Score](assets/badge.svg)](assets/demo.svg)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Runtime Dependencies: 0](https://img.shields.io/badge/dependencies-zero-10b981)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-chuanfeng-he-portradar-45fcfe07/badge.svg)](https://www.tensorblock.co/mcp/servers/github-chuanfeng-he-portradar-45fcfe07)


**English** | [简体中文](README.zh-CN.md)

</div>

![PortRadar Exposure Perimeter & Process Ancestry Radar](assets/demo.svg)

---

## Why `portradar`?

Every modern AI and full-stack developer workstation quietly accumulates a tangle of bound sockets: an `Ollama` or `vLLM` server accidentally listening on `0.0.0.0:11434` at a coffee shop, a `Redis` instance exposed to the entire Wi-Fi subnet, three drifted `Vite` servers (`:5173`, `:5174`, `:5175`) from yesterday's branches, an orphaned `node` process reparented to PID 1 eating 300 MB of RAM, or a `uvicorn` command line leaking `--api-key=...` to every local process via `ps`.

Raw OS utilities show socket rows—not **why** a port exists, **which Git repository & branch** spawned it, or **whether it is safely isolated to loopback**:

| Capability | `lsof -i -P -n` | `ss -tulnp` | `netstat -ano` | **`portradar`** |
| :--- | :---: | :---: | :---: | :---: |
| Cross-platform (`Linux /proc`, `macOS/BSD`, `Windows`) | POSIX only | Linux only | Varies by OS | **Unified CLI + JSON + SARIF** |
| Full `PID 1 -> tmux -> shell -> tool -> server` ancestry | Manual `ps` | No | No | **Automatic (`portradar why 8000`)** |
| Git repository & active branch attribution | No | No | No | **Automatic `.git/HEAD` walk** |
| Recognizes 50+ AI/LLM, Web, DB & Tunnel stacks | Raw binary name | Raw binary name | PID only | **Ollama, vLLM, Vite, Uvicorn, Redis, ...** |
| `0.0.0.0` Wildcard vs `127.0.0.1` Loopback security audit | No | No | No | **`PRAD001`–`PRAD008` + 0–100 Scorecard** |
| Plaintext CLI secret detection without printing secrets | Leaks raw args | N/A | N/A | **Scrubs to `[REDACTED]` + flags `CWE-214`** |
| Orphaned dev-server & sequential port-drift detection | No | No | No | **`PRAD005` + `PRAD007`** |
| Interactive Dark-Glass Web Studio & Read-Safe MCP Server | No | No | No | **`portradar serve` + `portradar mcp`** |

---

## Quickstart

Run instantly with zero installation via `uvx` (or install with `pip install portradar`):

```bash
# Scan live local listening ports, stacks, Git repos, and exposure perimeter
uvx portradar

# Preview the rich 11-listener synthetic developer workstation on any machine
uvx portradar --demo

# Ask "Why is port 8000 running?" — full PID ancestry tree, Git branch & safe fix
uvx portradar why 8000

# Run PRAD001-PRAD008 security & hygiene audit (terminal, json, markdown, sarif)
uvx portradar audit --fail-on high
uvx portradar audit --format sarif -o portradar.sarif

# Launch the read-only Dark-Glass Flight-Deck Web Studio on http://127.0.0.1:7780
uvx portradar serve --port 7780

# Export a pure-CSS animated dark-glass topology radar SVG & score badge
uvx portradar svg --demo -o radar.svg --badge badge.svg
```

 You can also invoke the short alias `prad` (`prad why 5173`, `prad audit`, `prad serve`).

---

## Deep-Dive Ownership Inspector (`portradar why <port_or_pid>`)

When `Address already in use` blocks port `8000` or `5173`, `portradar why` traces the exact lineage from `PID 1` through terminal multiplexers and package runners down to the socket owner:

```text
╭─ Why Is Port 8000/TCP Running?
│  Stack      : FastAPI / Uvicorn (web_dev)
│  Endpoint   : 127.0.0.1:8000 (loopback)
│  Process    : uvicorn (PID 4822, UID 1000)
│  Resources  : 186.4 MB RSS · Uptime 1h 30m
│  Workdir    : ~/workspace/agent-gateway
│  Git Repo   : agent-gateway (main)
│  Command    : uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --api-key=[REDACTED]
│
│  Process Ancestry Chain (PID 1 -> Listener):
│    ● systemd (pid=1) — /sbin/init
│      └─ tmux (pid=1840) — tmux new-session -s workstation
│        └─ zsh (pid=1912) — -zsh
│          └─ uv (pid=4810) — uv run uvicorn app.main:app ... --api-key=[REDACTED]
│            └─ uvicorn (pid=4822) — uvicorn app.main:app ... --api-key=[REDACTED]
│
│  Triggered Security & Hygiene Findings:
│    • [HIGH PRAD004 · CWE-214] Secret or API Token Passed in Plaintext CLI Arguments
│
│  Graceful Stop (read-only hint): kill -15 4822
╰──────────────────────────────────────────────────────────────────────────────
```

---

## Live Dark-Glass Web Studio (`portradar serve`)

```bash
portradar serve --port 7780          # Live workstation telemetry on 127.0.0.1:7780
portradar serve --port 7780 --demo   # Interactive demo workstation
```

- **Concentric Exposure Perimeter Radar**: Clickable vector blips separating outer `0.0.0.0 / ::` wildcard risks from the inner `127.0.0.1 / ::1` loopback safe zone.
- **Instant Filter Pills & Search**: Filter across `All`, `0.0.0.0 Exposed`, `Orphaned`, `AI / LLM`, `Web Dev`, and `Database`, or search by port, Git repository, branch, or PID.
- **Strictly Read-Only Architecture**: Bound to `127.0.0.1` by default with `Content-Security-Policy` and `X-Content-Type-Options: nosniff`; mutating HTTP verbs (`POST`/`PUT`/`DELETE`) return `405 Method Not Allowed`. Browser scripts can **never** terminate host processes—remediation commands are one-click copyable hints.

---

## Read-Safe MCP Server for AI Coding Agents (`portradar mcp`)

Give AI coding agents (**OpenAI Codex**, **Claude Code**, **Cursor**) safe, read-only situational awareness of which local dev servers are already running, which port to pick next, and why a port is occupied—without granting shell-kill tools.

### Claude Code / Cursor (`.mcp.json` or `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "portradar": {
      "command": "uvx",
      "args": ["portradar", "mcp"]
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.portradar]
command = "uvx"
args = ["portradar", "mcp"]
```

### Exposed Read-Only MCP Tools (Protocol `2024-11-05`, JSONL & `Content-Length` Framing)

| Tool Name | Purpose |
| :--- | :--- |
| `port_list_listeners` | List active TCP/UDP listeners filtered by `scope` (`all`, `exposed`, `loopback`, `wildcard_public`), `category`, or `port`. |
| `port_explain_owner` | Explain any `port` or `pid` with full PID ancestry, Git repo/branch, memory, findings, and safe rebind hints. |
| `port_audit_exposure` | Run `PRAD001`–`PRAD008` checks filtered by `min_severity` and return the 0–100 Network Hygiene Scorecard. |
| `port_check_availability` | Check which candidate `ports: list[int]` are free vs occupied and get the next available contiguous port. |

---

## Exposure & Process-Hygiene Audit Rules (`PRAD001`–`PRAD008`)

| Rule ID | Severity | CWE | Title & Detection Logic |
| :--- | :---: | :---: | :--- |
| `PRAD001` | `CRITICAL` | `CWE-284` | **Database or Cache Exposed on Wildcard Interface** (`PostgreSQL`, `Redis`, `MySQL`, `MongoDB`, `Qdrant`, `ClickHouse`, etc. on `0.0.0.0` / `::`) |
| `PRAD002` | `CRITICAL` | `CWE-668` | **Local AI / LLM Runtime or Notebook Exposed on Wildcard Interface** (`Ollama`, `vLLM`, `SGLang`, `llama.cpp`, `JupyterLab`, `Gradio`, `Ray`, etc. on `0.0.0.0` / `::`) |
| `PRAD003` | `HIGH` | `CWE-250` | **User Dev/App Server Running as `root` on Unprivileged Port** (UID `0` workload bound to port `>= 1024`) |
| `PRAD004` | `HIGH` | `CWE-214` | **Secret or API Token Passed in Plaintext CLI Arguments** (`--api-key`, `--token`, `--password`, `Bearer`, `sk-...`, `ghp_...`, DB URIs visible in `ps`) |
| `PRAD005` | `MEDIUM` | `CWE-404` | **Orphaned Dev Server Reparented to PID 1** (abandoned user dev server whose parent terminal/IDE exited) |
| `PRAD006` | `MEDIUM` | `CWE-668` | **Hot-Reload Web Dev Server Bound to Wildcard Interface** (`Vite`, `Next.js`, `Uvicorn`, `Flask`, `Astro`, etc. on `0.0.0.0` / `::`) |
| `PRAD007` | `LOW` | `CWE-400` | **Multi-Instance Port Drift** (3+ concurrent listeners of the same dev stack on sequential ports, e.g. `:5173`, `:5174`, `:5175`) |
| `PRAD008` | `LOW` | `CWE-400` | **High-Memory Network Listener** (process RSS `>= 1536 MB`, configurable via `pyproject.toml`) |

---

## Optional `pyproject.toml` Configuration

Customize thresholds or silence expected ports in `[tool.portradar]`:

```toml
[tool.portradar]
high_rss_mb = 2048
fail_on = "high"
ignored_rules = ["PRAD008"]
ignored_ports = [9100]
```

---

## Privacy & Security by Design

- **Zero Telemetry & Offline-First**: Pure Python standard library (`dependencies = []`) with zero outbound network requests and zero external CDN calls in the Web Studio or SVG exports.
- **Pre-Storage Secret Redaction**: Command-line arguments are scrubbed (`--api-key=[REDACTED]`, database credentials scrubbed to `[REDACTED]`) inside the collector before building `PortListener` objects—raw secret values are never stored in memory snapshots, JSON, SARIF, or terminal tables.
- **Automatic Path Anonymization**: Personal home directories across Linux, macOS, and Windows are automatically normalized to `~`.

---

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 chuanfeng-he.
