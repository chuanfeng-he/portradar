"""Typed domain models for PortRadar listeners, process ancestry, and exposure audits."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import Enum


class Transport(str, Enum):
    """Socket transport family."""

    TCP = "tcp"
    TCP6 = "tcp6"
    UDP = "udp"
    UDP6 = "udp6"


class BindScope(str, Enum):
    """Network exposure perimeter classification of a bound local socket."""

    LOOPBACK = "loopback"
    WILDCARD_PUBLIC = "wildcard_public"
    LAN_INTERFACE = "lan_interface"
    LINK_LOCAL = "link_local"


class StackCategory(str, Enum):
    """Developer workload or daemon family classification."""

    AI_LLM = "ai_llm"
    WEB_DEV = "web_dev"
    DATABASE = "database"
    INFRA_PROXY = "infra_proxy"
    SYSTEM = "system"
    CUSTOM = "custom"


class Severity(str, Enum):
    """Audit finding severity tier."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        ranks = {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }
        return ranks[self]

    def meets_threshold(self, threshold: Severity) -> bool:
        return self.rank >= threshold.rank


def classify_bind_scope(address: str) -> BindScope:
    """Classify an IPv4/IPv6 bind address into its exposure perimeter."""
    cleaned = address.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]

    if cleaned in {"", "*", "0.0.0.0", "::", "0:0:0:0:0:0:0:0"}:
        return BindScope.WILDCARD_PUBLIC
    if cleaned.lower() == "localhost":
        return BindScope.LOOPBACK

    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError:
        return BindScope.LAN_INTERFACE

    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
        parsed = parsed.ipv4_mapped

    if parsed.is_unspecified:
        return BindScope.WILDCARD_PUBLIC
    if parsed.is_loopback:
        return BindScope.LOOPBACK
    if parsed.is_link_local:
        return BindScope.LINK_LOCAL
    return BindScope.LAN_INTERFACE


def format_uptime_human(seconds: int) -> str:
    """Render an elapsed uptime in seconds into a compact human string."""
    total = max(0, int(seconds))
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, mins = divmod(minutes, 60)
    if hours < 24:
        return f"{hours}h {mins:02d}m"
    days, hrs = divmod(hours, 24)
    return f"{days}d {hrs:02d}h"


@dataclass(frozen=True)
class AncestorNode:
    """A single process node along the parent ancestry chain from PID 1 to the listener."""

    pid: int
    comm: str
    cmdline_redacted: str

    def to_dict(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "comm": self.comm,
            "cmdline_redacted": self.cmdline_redacted,
        }


@dataclass(frozen=True)
class PortListener:
    """Normalized representation of a bound local TCP/UDP port and its owning process."""

    port: int
    protocol: str
    ip_version: int
    bind_address: str
    bind_scope: BindScope
    pid: int | None
    process_name: str
    cmdline_redacted: str
    had_cli_secret: bool
    uid: int | None
    is_root: bool
    rss_mb: float
    uptime_seconds: int
    cwd_display: str
    git_repo: str | None
    git_branch: str | None
    stack_name: str
    stack_category: StackCategory
    ancestry: tuple[AncestorNode, ...]
    is_orphan: bool

    @property
    def transport(self) -> Transport:
        proto = self.protocol.lower()
        if proto == "udp":
            return Transport.UDP6 if self.ip_version == 6 else Transport.UDP
        return Transport.TCP6 if self.ip_version == 6 else Transport.TCP

    @property
    def endpoint_display(self) -> str:
        if self.ip_version == 6 and not self.bind_address.startswith("["):
            return f"[{self.bind_address}]:{self.port}"
        return f"{self.bind_address}:{self.port}"

    @property
    def is_exposed(self) -> bool:
        return self.bind_scope in (BindScope.WILDCARD_PUBLIC, BindScope.LAN_INTERFACE)

    @property
    def uptime_human(self) -> str:
        return format_uptime_human(self.uptime_seconds)

    @property
    def git_display(self) -> str:
        if not self.git_repo:
            return ""
        if self.git_branch:
            return f"{self.git_repo} ({self.git_branch})"
        return self.git_repo

    @property
    def ancestry_chain_display(self) -> str:
        if not self.ancestry:
            return f"{self.process_name}({self.pid})" if self.pid is not None else self.process_name
        chain = " -> ".join(f"{node.comm}({node.pid})" for node in self.ancestry)
        return f"{chain} [ORPHAN]" if self.is_orphan else chain

    def to_dict(self) -> dict[str, object]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "ip_version": self.ip_version,
            "transport": self.transport.value,
            "bind_address": self.bind_address,
            "bind_scope": self.bind_scope.value,
            "endpoint": self.endpoint_display,
            "is_exposed": self.is_exposed,
            "pid": self.pid,
            "process_name": self.process_name,
            "cmdline_redacted": self.cmdline_redacted,
            "had_cli_secret": self.had_cli_secret,
            "uid": self.uid,
            "is_root": self.is_root,
            "rss_mb": round(self.rss_mb, 1),
            "uptime_seconds": self.uptime_seconds,
            "uptime_human": self.uptime_human,
            "cwd_display": self.cwd_display,
            "git_repo": self.git_repo,
            "git_branch": self.git_branch,
            "git_display": self.git_display,
            "stack_name": self.stack_name,
            "stack_category": self.stack_category.value,
            "ancestry": [node.to_dict() for node in self.ancestry],
            "ancestry_chain": self.ancestry_chain_display,
            "is_orphan": self.is_orphan,
        }


@dataclass(frozen=True)
class Finding:
    """A single network-hygiene, exposure, privilege, or credential finding."""

    rule_id: str
    severity: Severity
    title: str
    port: int
    pid: int | None
    message: str
    remediation: str
    cwe: str

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "port": self.port,
            "pid": self.pid,
            "message": self.message,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


@dataclass(frozen=True)
class RadarSnapshot:
    """Complete point-in-time snapshot of bound local sockets, process ancestry, and audit results."""

    generated_at: str
    platform_name: str
    is_demo: bool
    listeners: tuple[PortListener, ...]
    findings: tuple[Finding, ...]
    score: int
    grade: str

    def to_dict(self) -> dict[str, object]:
        return {
            "generated_at": self.generated_at,
            "platform_name": self.platform_name,
            "is_demo": self.is_demo,
            "score": self.score,
            "grade": self.grade,
            "summary": {
                "total_listeners": len(self.listeners),
                "wildcard_exposed": sum(
                    1 for item in self.listeners if item.bind_scope == BindScope.WILDCARD_PUBLIC
                ),
                "lan_exposed": sum(
                    1 for item in self.listeners if item.bind_scope == BindScope.LAN_INTERFACE
                ),
                "loopback_safe": sum(
                    1 for item in self.listeners if item.bind_scope == BindScope.LOOPBACK
                ),
                "orphaned_count": sum(1 for item in self.listeners if item.is_orphan),
                "cli_secret_count": sum(1 for item in self.listeners if item.had_cli_secret),
                "total_rss_mb": round(sum(item.rss_mb for item in self.listeners), 1),
                "findings_count": len(self.findings),
            },
            "listeners": [listener.to_dict() for listener in self.listeners],
            "findings": [finding.to_dict() for finding in self.findings],
        }
