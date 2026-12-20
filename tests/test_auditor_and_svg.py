"""Unit tests for `PRAD001`–`PRAD008` auditor rules, SARIF 2.1.0 schema, config, and SVG validity."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from portradar.auditor import (
    RULE_CATALOG,
    build_snapshot,
    evaluate_findings,
    format_markdown,
    format_sarif,
)
from portradar.collectors.demo import build_demo_snapshot
from portradar.config import RadarConfig, load_radar_config
from portradar.models import (
    AncestorNode,
    BindScope,
    PortListener,
    StackCategory,
)
from portradar.svg import render_badge_svg, render_radar_svg


def _make_listener(
    *,
    port: int = 8000,
    ip_version: int = 4,
    bind_address: str = "127.0.0.1",
    bind_scope: BindScope = BindScope.LOOPBACK,
    pid: int | None = 2000,
    process_name: str = "uvicorn",
    cmdline_redacted: str = "uvicorn app:app",
    had_cli_secret: bool = False,
    uid: int | None = 1000,
    is_root: bool = False,
    rss_mb: float = 120.0,
    stack_name: str = "FastAPI / Uvicorn",
    stack_category: StackCategory = StackCategory.WEB_DEV,
    is_orphan: bool = False,
) -> PortListener:
    return PortListener(
        port=port,
        protocol="tcp",
        ip_version=ip_version,
        bind_address=bind_address,
        bind_scope=bind_scope,
        pid=pid,
        process_name=process_name,
        cmdline_redacted=cmdline_redacted,
        had_cli_secret=had_cli_secret,
        uid=uid,
        is_root=is_root,
        rss_mb=rss_mb,
        uptime_seconds=600,
        cwd_display="~/service & <app>",
        git_repo="svc-repo",
        git_branch="main",
        stack_name=stack_name,
        stack_category=stack_category,
        ancestry=(
            AncestorNode(1, "systemd", "/sbin/init"),
            AncestorNode(pid or 2000, process_name, cmdline_redacted),
        ),
        is_orphan=is_orphan,
    )


def test_clean_loopback_snapshot_scores_100_a_plus() -> None:
    clean = _make_listener(port=5432, stack_name="PostgreSQL", stack_category=StackCategory.DATABASE)
    snap = build_snapshot((clean,), platform_name="linux")
    assert snap.findings == ()
    assert snap.score == 100
    assert snap.grade == "A+"


def test_prad001_wildcard_database_critical() -> None:
    db = _make_listener(
        port=6379,
        bind_address="0.0.0.0",
        bind_scope=BindScope.WILDCARD_PUBLIC,
        process_name="redis-server",
        stack_name="Redis",
        stack_category=StackCategory.DATABASE,
    )
    findings = evaluate_findings((db,))
    assert [f.rule_id for f in findings] == ["PRAD001"]
    assert findings[0].cwe == "CWE-284"


def test_prad002_wildcard_ai_llm_critical() -> None:
    llm = _make_listener(
        port=11434,
        bind_address="0.0.0.0",
        bind_scope=BindScope.WILDCARD_PUBLIC,
        process_name="ollama",
        stack_name="Ollama LLM",
        stack_category=StackCategory.AI_LLM,
    )
    findings = evaluate_findings((llm,))
    assert [f.rule_id for f in findings] == ["PRAD002"]
    assert findings[0].cwe == "CWE-668"


def test_prad003_root_dev_server_on_unprivileged_port() -> None:
    root_dev = _make_listener(port=3000, uid=0, is_root=True)
    findings = evaluate_findings((root_dev,))
    assert [f.rule_id for f in findings] == ["PRAD003"]
    assert findings[0].cwe == "CWE-250"

    # Privileged system daemon on port 22 must NOT trigger PRAD003
    sshd = _make_listener(
        port=22,
        uid=0,
        is_root=True,
        process_name="sshd",
        stack_name="OpenSSH Daemon",
        stack_category=StackCategory.SYSTEM,
    )
    assert evaluate_findings((sshd,)) == ()


def test_prad004_plaintext_cli_secret() -> None:
    secret_srv = _make_listener(
        port=8000,
        had_cli_secret=True,
        cmdline_redacted="uvicorn app:app --api-key=[REDACTED]",
    )
    findings = evaluate_findings((secret_srv,))
    assert [f.rule_id for f in findings] == ["PRAD004"]
    assert findings[0].cwe == "CWE-214"


def test_prad005_orphaned_dev_server() -> None:
    orphan = _make_listener(port=5173, is_orphan=True, stack_name="Vite Dev Server")
    findings = evaluate_findings((orphan,))
    assert [f.rule_id for f in findings] == ["PRAD005"]
    assert findings[0].cwe == "CWE-404"


def test_prad006_wildcard_web_dev_server() -> None:
    wild_vite = _make_listener(
        port=5173,
        bind_address="::",
        ip_version=6,
        bind_scope=BindScope.WILDCARD_PUBLIC,
        stack_name="Vite Dev Server",
    )
    findings = evaluate_findings((wild_vite,))
    assert [f.rule_id for f in findings] == ["PRAD006"]
    assert findings[0].cwe == "CWE-668"


def test_prad007_multi_instance_port_drift_and_no_dual_stack_false_positive() -> None:
    # Dual-stack IPv4 + IPv6 on same port 5173 + 5174 (only 2 distinct ports) -> NO drift
    v4 = _make_listener(port=5173, ip_version=4, bind_address="127.0.0.1", stack_name="Vite Dev Server")
    v6 = _make_listener(port=5173, ip_version=6, bind_address="::1", stack_name="Vite Dev Server")
    p2 = _make_listener(port=5174, pid=2001, stack_name="Vite Dev Server")
    assert evaluate_findings((v4, v6, p2)) == ()

    # Adding 3rd sequential port 5175 triggers PRAD007
    p3 = _make_listener(port=5175, pid=2002, stack_name="Vite Dev Server")
    findings = evaluate_findings((v4, p2, p3))
    assert [f.rule_id for f in findings] == ["PRAD007"]
    assert findings[0].port == 5175


def test_prad008_high_rss_and_config_overrides(tmp_path: Path) -> None:
    heavy = _make_listener(port=8080, rss_mb=1800.0)
    findings = evaluate_findings((heavy,))
    assert [f.rule_id for f in findings] == ["PRAD008"]

    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[tool.portradar]\nhigh_rss_mb = 4096\nignored_rules = ["PRAD004"]\nignored_ports = [9999]\nfail_on = "high"\n',
        encoding="utf-8",
    )
    cfg = load_radar_config(pyproject)
    assert cfg.high_rss_mb == 4096.0
    assert cfg.fail_on == "high"
    assert evaluate_findings((heavy,), config=cfg) == ()
    assert evaluate_findings(
        (_make_listener(port=9999, had_cli_secret=True),),
        config=RadarConfig(ignored_ports=frozenset({9999})),
    ) == ()


def test_demo_snapshot_triggers_all_eight_rules_and_valid_sarif() -> None:
    demo = build_demo_snapshot()
    assert len(demo.listeners) == 11
    triggered_rules = {f.rule_id for f in demo.findings}
    expected_all = {spec.rule_id for spec in RULE_CATALOG}
    assert triggered_rules == expected_all

    sarif_doc = json.loads(format_sarif(demo))
    assert sarif_doc["version"] == "2.1.0"
    run = sarif_doc["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 8
    assert len(run["results"]) == len(demo.findings)

    md = format_markdown(demo)
    assert "# PortRadar Network Exposure & Process-Ancestry Report" in md
    assert "PRAD001" in md
    assert "PRAD008" in md


def test_radar_and_badge_svg_are_valid_xml_with_zero_scripts() -> None:
    demo = build_demo_snapshot()
    radar_xml = render_radar_svg(demo)
    badge_xml = render_badge_svg(demo)

    assert "<script" not in radar_xml.lower()
    assert "<script" not in badge_xml.lower()
    assert "@keyframes spinSweep" in radar_xml
    assert "0.0.0.0:11434" in radar_xml

    root_radar = ET.fromstring(radar_xml)
    root_badge = ET.fromstring(badge_xml)
    assert root_radar.tag.endswith("svg")
    assert root_badge.tag.endswith("svg")

    # Test XML escaping on special characters in stack/repo names
    tricky = _make_listener(
        port=4000,
        stack_name="Custom <R&D> & \"Server\"",
    )
    escaped_svg = render_radar_svg(build_snapshot((tricky,), platform_name="linux"))
    ET.fromstring(escaped_svg)
