from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    url: str
    normalized: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "url": self.url,
            "normalized": self.normalized,
            "evidence": self.evidence,
        }


@dataclass
class Policy:
    allowed_schemes: list[str] = field(default_factory=lambda: ["https"])
    allowed_hosts: list[str] = field(default_factory=list)  # exact or *.suffix
    allowed_ports: list[int] = field(default_factory=lambda: [443])
    allow_userinfo: bool = False
    allow_ip_literals: bool = False
    allow_private_network: bool = False
    allow_redirects: bool = False
    max_url_length: int = 2048
    max_redirects: int = 0
    forbid_backslash: bool = True
    forbid_confusable_host: bool = True
    require_port_match: bool = True

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Policy":
        known = {
            "allowed_schemes",
            "allowed_hosts",
            "allowed_ports",
            "allow_userinfo",
            "allow_ip_literals",
            "allow_private_network",
            "allow_redirects",
            "max_url_length",
            "max_redirects",
            "forbid_backslash",
            "forbid_confusable_host",
            "require_port_match",
        }
        unknown = sorted(set(data.keys()) - known)
        if unknown:
            raise ValueError(f"unknown policy keys: {', '.join(unknown)}")
        p = Policy()
        for k, v in data.items():
            setattr(p, k, v)
        p.allowed_schemes = [str(s).lower() for s in p.allowed_schemes]
        p.allowed_hosts = [str(h).lower().rstrip(".") for h in p.allowed_hosts]
        p.allowed_ports = [int(x) for x in p.allowed_ports]
        p.max_url_length = int(p.max_url_length)
        p.max_redirects = int(p.max_redirects)
        return p

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_schemes": self.allowed_schemes,
            "allowed_hosts": self.allowed_hosts,
            "allowed_ports": self.allowed_ports,
            "allow_userinfo": self.allow_userinfo,
            "allow_ip_literals": self.allow_ip_literals,
            "allow_private_network": self.allow_private_network,
            "allow_redirects": self.allow_redirects,
            "max_url_length": self.max_url_length,
            "max_redirects": self.max_redirects,
            "forbid_backslash": self.forbid_backslash,
            "forbid_confusable_host": self.forbid_confusable_host,
            "require_port_match": self.require_port_match,
        }


@dataclass
class Decision:
    url: str
    normalized: str
    verdict: Verdict
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "normalized": self.normalized,
            "verdict": self.verdict.value,
            "findings": [f.to_dict() for f in self.findings],
        }
