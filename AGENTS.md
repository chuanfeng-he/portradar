# AGENTS.md — portradar

Canonical engineering instructions for AI coding agents (OpenAI Codex, Claude Code, Cursor, GitHub Copilot, Gemini).

## Project Overview

`portradar` is a zero-dependency Python (`>=3.10`) developer CLI, Dark-Glass Web Studio, vector SVG radar generator, and strictly read-only `stdio` Model Context Protocol (MCP) server for local listening sockets, process ancestry, Git attribution, and exposure auditing:

1. **Typed Models, Privacy Redactor & Stack Catalog (`src/portradar/models.py`, `src/portradar/redact.py`, `src/portradar/stacks.py`, `src/portradar/config.py`)**: Core dataclasses/enums, pre-storage CLI secret scrubber (`[REDACTED]` + `had_cli_secret` tracking) and home-directory (`~`) anonymizer, plus 50+ AI/LLM, Web, Database, Infra, and OS daemon signatures.
2. **Cross-Platform Collectors (`src/portradar/collectors/linux_proc.py`, `src/portradar/collectors/bsd_lsof.py`, `src/portradar/collectors/win_netstat.py`, `src/portradar/collectors/git_context.py`, `src/portradar/collectors/demo.py`, `src/portradar/collectors/live.py`)**: Pure-stdlib Linux `/proc/net` & `/proc/<pid>` parser, macOS/BSD `lsof -F` + `ps` parser, Windows `netstat -ano` + `tasklist` parser, Git working-tree branch resolver, and deterministic 11-listener `--demo` snapshot.
3. **Exposure Auditor & Reporters (`src/portradar/auditor.py`)**: 8 network-hygiene and security rules (`PRAD001`–`PRAD008`), 0–100 Network Hygiene Scorecard (`A+`–`F`), and ANSI terminal, JSON, Markdown, and SARIF 2.1.0 reporters.
4. **Vector SVG, Web Studio, MCP & CLI (`src/portradar/svg.py`, `src/portradar/web.py`, `src/portradar/mcp_server.py`, `src/portradar/cli.py`)**: Pure-CSS animated dark-glass radar SVG exporter, read-only `127.0.0.1` Flight-Deck HTTP studio, dual-framing JSONL / `Content-Length` `stdio` MCP server, and `portradar` / `prad` CLI.

## Verified Directory Layout

- `src/portradar/` — Core typed package, collectors, auditor, SVG exporter, Web Studio, MCP server, and CLI.
- `tests/` — Deterministic cross-platform `pytest` unit and integration suite.
- `assets/demo.svg` — Synthetic `--demo` dark-glass radar topology showcase.
- `assets/badge.svg` — Synthetic `--demo` shields-style hygiene score badge.

## Verification Commands

```bash
ruff check src tests
mypy --strict --python-version 3.10 -p portradar
pytest -v
```

## Mandatory Guardrails

- **Zero Runtime Dependencies**: Keep `dependencies = []` in `pyproject.toml` using strictly the Python standard library (optional `tomli` loaded dynamically via `importlib.import_module` only on Python `<3.11`, with zero type-suppression comments).
- **Read-Only Safety**: Never add process-killing endpoints or destructive tools to `src/portradar/web.py` or `src/portradar/mcp_server.py`.
- **Strict Privacy Hygiene**: Never embed local usernames, hostnames, workstation home paths, private LAN IPs, or live host `/proc` data in code, tests, docs, or SVG assets (`assets/demo.svg` and `assets/badge.svg` must always be generated from `--demo`).
