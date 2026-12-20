"""Optional TOML project configuration loader for `[tool.portradar]`."""

from __future__ import annotations

import importlib
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RadarConfig:
    """User-configurable audit thresholds loaded from `pyproject.toml`."""

    high_rss_mb: float = 1536.0
    fail_on: str = "none"
    ignored_rules: frozenset[str] = frozenset()
    ignored_ports: frozenset[int] = frozenset()


def loads_toml_dict(raw: str) -> dict[str, object]:
    """Parse TOML text using stdlib `tomllib` (3.11+) or optional `tomli` (3.10)."""
    mod_name = "tomllib" if sys.version_info >= (3, 11) else "tomli"
    try:
        toml_mod = importlib.import_module(mod_name)
    except ModuleNotFoundError:
        return {}
    loads_fn = getattr(toml_mod, "loads", None)
    if not callable(loads_fn):
        return {}
    parsed = loads_fn(raw)
    if isinstance(parsed, dict):
        return {str(k): v for k, v in parsed.items()}
    return {}


def load_radar_config(pyproject_path: Path | None = None) -> RadarConfig:
    """Load `[tool.portradar]` settings from `pyproject.toml` when present."""
    candidate = pyproject_path if pyproject_path is not None else Path.cwd() / "pyproject.toml"
    if not candidate.is_file():
        return RadarConfig()
    try:
        raw = candidate.read_text(encoding="utf-8")
    except OSError:
        return RadarConfig()

    doc = loads_toml_dict(raw)
    tool_tbl = doc.get("tool")
    if not isinstance(tool_tbl, dict):
        return RadarConfig()
    cfg_tbl = tool_tbl.get("portradar")
    if not isinstance(cfg_tbl, dict):
        return RadarConfig()

    high_rss_raw = cfg_tbl.get("high_rss_mb", 1536.0)
    high_rss_mb = (
        float(high_rss_raw)
        if isinstance(high_rss_raw, (int, float)) and float(high_rss_raw) > 0
        else 1536.0
    )

    fail_on_raw = cfg_tbl.get("fail_on", "none")
    fail_on = str(fail_on_raw).lower() if isinstance(fail_on_raw, str) else "none"

    ignored_rules_raw = cfg_tbl.get("ignored_rules", [])
    ignored_rules: set[str] = set()
    if isinstance(ignored_rules_raw, list):
        for item in ignored_rules_raw:
            if isinstance(item, str):
                ignored_rules.add(item.strip().upper())

    ignored_ports_raw = cfg_tbl.get("ignored_ports", [])
    ignored_ports: set[int] = set()
    if isinstance(ignored_ports_raw, list):
        for item in ignored_ports_raw:
            if isinstance(item, int) and 1 <= item <= 65535:
                ignored_ports.add(item)

    return RadarConfig(
        high_rss_mb=high_rss_mb,
        fail_on=fail_on,
        ignored_rules=frozenset(ignored_rules),
        ignored_ports=frozenset(ignored_ports),
    )
