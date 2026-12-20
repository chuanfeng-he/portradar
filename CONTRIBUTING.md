# Contributing to PortRadar

Thank you for contributing to `portradar`!

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Quality Gates

Every pull request must pass all three checks with zero warnings or errors:

```bash
ruff check src tests
mypy --strict --python-version 3.10 -p portradar
pytest -v
```

## Engineering & Privacy Rules

1. **Zero Runtime Dependencies**: All core functionality under `src/portradar/` must rely solely on the Python 3.10+ standard library (`dependencies = []`).
2. **Cross-Platform Testability**: OS collectors (`linux_proc.py`, `bsd_lsof.py`, `win_netstat.py`) must expose pure text/filesystem parsing functions so unit tests execute deterministically across Linux, macOS, and Windows.
3. **Read-Only Guarantees**: Neither the Web Studio (`portradar serve`) nor the MCP Server (`portradar mcp`) may execute process-termination or system-mutating commands.
4. **Zero Workstation PII**: Never commit real `/proc` snapshots, workstation paths, usernames, hostnames, private LAN IPs, or real tokens. Regenerate showcase SVGs strictly with `portradar svg --demo -o assets/demo.svg --badge assets/badge.svg`.
