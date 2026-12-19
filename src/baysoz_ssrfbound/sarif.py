from __future__ import annotations

from typing import Any

from . import __version__
from .model import Decision, Severity

_SEVERITY_TO_SARIF = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_RULE_META: dict[str, tuple[str, str]] = {
    "SSRF000": ("URL parse/canonicalization failure", "URL could not be parsed safely."),
    "SSRF001": ("Control characters in URL", "Reject control characters in URL input."),
    "SSRF002": ("Backslash in URL", "Reject backslashes to avoid parser differentials."),
    "SSRF003": ("Unicode confusable characters", "Reject confusable/format characters in URL."),
    "SSRF004": ("Fragment present", "Fragments are not meaningful for server-side fetch targets."),
    "SSRF010": ("Scheme not allowed", "Only explicitly allowed schemes may be used."),
    "SSRF011": ("Port not allowed", "Only explicitly allowed destination ports may be used."),
    "SSRF012": ("Userinfo not allowed", "Userinfo enables allowlist confusion attacks."),
    "SSRF020": (
        "IP literal host not allowed",
        "IP literals bypass hostname allowlists and DNS controls.",
    ),
    "SSRF021": (
        "Private/reserved IP target",
        "Private/reserved address space must not be fetchable.",
    ),
    "SSRF022": ("Localhost hostname target", "Localhost names must not be fetchable."),
    "SSRF023": ("Internal-suffix hostname target", "Internal suffixes must not be fetchable."),
    "SSRF030": ("Host not in allowlist", "Destination host must match policy allowlist."),
    "SSRF040": ("URL too long", "Overlong URLs are rejected."),
    "SSRF041": (
        "CRLF percent-encoding in URL",
        "CRLF encoding may indicate request-splitting payloads.",
    ),
    "SSRF042": ("Encoded @ in authority", "Encoded @ may indicate parser confusion."),
}


def to_sarif(decisions: list[Decision]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for d in decisions:
        for f in d.findings:
            meta = _RULE_META.get(f.rule_id, (f.title, f.message))
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.rule_id,
                    "shortDescription": {"text": meta[0]},
                    "fullDescription": {"text": meta[1]},
                    "defaultConfiguration": {
                        "level": _SEVERITY_TO_SARIF.get(f.severity, "warning")
                    },
                    "properties": {"security-severity": _security_severity(f.severity)},
                }
            result = {
                "ruleId": f.rule_id,
                "level": _SEVERITY_TO_SARIF.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "url-input"},
                        },
                        "logicalLocations": [
                            {
                                "kind": "url",
                                "name": d.url,
                            }
                        ],
                    }
                ],
                "properties": {
                    "url": d.url,
                    "normalized": d.normalized,
                    "severity": f.severity.value,
                    "evidence": f.evidence,
                },
            }
            results.append(result)

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-ssrfbound",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-ssrfbound",
                        "organization": "Baysöz Labs",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [{"executionSuccessful": True}],
            }
        ],
    }


def _security_severity(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "9.8",
        Severity.HIGH: "8.1",
        Severity.MEDIUM: "5.6",
        Severity.LOW: "3.1",
        Severity.INFO: "0.0",
    }[sev]
