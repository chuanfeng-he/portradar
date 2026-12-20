# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Security Model

`portradar` is designed as a **local, offline-first, read-only** diagnostic tool:

- **No Outbound Network Traffic**: `portradar` never sends telemetry, analytics, or socket metadata over the network.
- **Pre-Storage Secret Redaction**: Command-line credentials (`--api-key`, `--token`, `--password`, `Authorization: Bearer`, API key prefixes, and database URIs) are redacted to `[REDACTED]` prior to constructing in-memory `PortListener` records.
- **Loopback-Bound Read-Only Web Studio**: `portradar serve` binds to `127.0.0.1` by default, rejects mutating HTTP verbs (`POST`, `PUT`, `DELETE`) with `405 Method Not Allowed`, and sets `Content-Security-Policy` and `X-Content-Type-Options: nosniff`.
- **Read-Only MCP Server**: `portradar mcp` exposes strictly read-only inspection tools (`readOnlyHint: true`, `destructiveHint: false`) and never terminates processes.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via [GitHub Security Advisories](https://github.com/chuanfeng-he/portradar/security/advisories/new) rather than opening a public issue. Include reproduction steps and affected OS/Python versions. You can expect an initial response within 72 hours.
