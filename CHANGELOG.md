# Changelog

All notable changes to `portradar` are documented in this file.

## [0.1.0] - 2026-01-15

### Added
- Cross-platform zero-dependency listening socket & process-ancestry collectors for Linux (`/proc/net/{tcp,tcp6,udp,udp6}` + `ss` fallback), macOS/BSD (`lsof -F` + `ps`), and Windows (`netstat -ano` + `tasklist`).
- Automatic `.git/HEAD` working-tree and worktree branch attribution plus workstation home-path (`~`) anonymization and pre-storage CLI secret redaction.
- Signature classifier recognizing 50+ AI/LLM, Web Dev, Database, Tunnel/Proxy, and OS system daemon stacks with PID-1 orphan detection.
- Network exposure & process-hygiene auditor (`PRAD001`–`PRAD008`) with 0–100 Network Hygiene Scorecard (`A+` to `F`) and Terminal, JSON, Markdown, and OASIS SARIF 2.1.0 reporters.
- Pure-CSS animated dark-glass topology radar SVG (`portradar svg`) and shields score badge generator.
- Strictly read-only Dark-Glass Web Studio (`portradar serve`) and dual-framing (`JSONL` + `Content-Length`) `stdio` MCP server (`portradar mcp`).
