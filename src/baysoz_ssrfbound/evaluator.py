from __future__ import annotations

import ipaddress

from .canonicalize import CanonicalizeError, canonicalize_url
from .model import Decision, Finding, Policy, Severity, Verdict


def _is_private_ip(ip: ipaddress._BaseAddress) -> bool:
    # Covers loopback, private, link-local, multicast, reserved, unspecified.
    # Also blocks IPv4-mapped IPv6 with private target.
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return _is_private_ip(ip.ipv4_mapped)
        if ip.sixtofour:
            return _is_private_ip(ip.sixtofour)
        if ip.teredo:
            for addr in ip.teredo:
                if isinstance(addr, ipaddress._BaseAddress) and _is_private_ip(addr):
                    return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _host_matches_allowlist(host: str, patterns: list[str]) -> bool:
    h = host.lower().rstrip(".")
    for p in patterns:
        pat = p.lower().rstrip(".")
        if not pat:
            continue
        if pat.startswith("*."):
            suffix = pat[2:]
            if not suffix:
                continue
            if h == suffix or h.endswith("." + suffix):
                return True
        elif h == pat:
            return True
    return False


def _finding(
    rule_id: str,
    severity: Severity,
    title: str,
    message: str,
    url: str,
    normalized: str = "",
    **evidence: object,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        title=title,
        message=message,
        url=url,
        normalized=normalized,
        evidence=dict(evidence),
    )


def evaluate_url(raw: str, policy: Policy) -> Decision:
    findings: list[Finding] = []
    try:
        c = canonicalize_url(raw)
    except CanonicalizeError as exc:
        findings.append(
            _finding(
                "SSRF000",
                Severity.HIGH,
                "URL parse/canonicalization failure",
                f"URL rejected during canonicalization: {exc}",
                raw,
                reason=str(exc),
            )
        )
        return Decision(url=raw, normalized="", verdict=Verdict.DENY, findings=findings)

    normalized = c.normalized

    def add(rule: str, sev: Severity, title: str, msg: str, **ev: object) -> None:
        findings.append(_finding(rule, sev, title, msg, raw, normalized, **ev))

    if c.has_control:
        add(
            "SSRF001",
            Severity.HIGH,
            "Control characters in URL",
            "URL contains control characters; reject to prevent parser differential bypasses.",
        )
    if c.has_backslash and policy.forbid_backslash:
        add(
            "SSRF002",
            Severity.HIGH,
            "Backslash in URL",
            "URL contains backslash; parser/client normalization differences can enable "
            "allowlist bypasses.",
        )
    if c.has_confusable and policy.forbid_confusable_host:
        add(
            "SSRF003",
            Severity.HIGH,
            "Unicode confusable characters",
            "URL contains Unicode confusable or format characters that can bypass host allowlists.",
        )
    if c.fragment:
        add(
            "SSRF004",
            Severity.LOW,
            "Fragment present",
            "URL fragment is client-side only; presence is suspicious for fetch-policy inputs.",
            fragment=c.fragment,
        )

    if c.scheme not in policy.allowed_schemes:
        add(
            "SSRF010",
            Severity.HIGH,
            "Scheme not allowed",
            f"Scheme '{c.scheme}' is not in allowed schemes {policy.allowed_schemes}.",
            scheme=c.scheme,
            allowed_schemes=policy.allowed_schemes,
        )

    if policy.require_port_match:
        if c.port is None:
            add(
                "SSRF011",
                Severity.MEDIUM,
                "Missing explicit port resolution",
                "URL port could not be resolved; deny by default.",
            )
        elif c.port not in policy.allowed_ports:
            add(
                "SSRF011",
                Severity.HIGH,
                "Port not allowed",
                f"Port {c.port} is not in allowed ports {policy.allowed_ports}.",
                port=c.port,
                allowed_ports=policy.allowed_ports,
            )

    if (c.username or c.password) and not policy.allow_userinfo:
        add(
            "SSRF012",
            Severity.HIGH,
            "Userinfo not allowed",
            "URL contains userinfo (@) which can enable allowlist confusion "
            "(e.g. allowed.com@evil.com).",
            username_present=bool(c.username),
            password_present=bool(c.password),
        )

    if c.host_is_ip:
        if not policy.allow_ip_literals:
            add(
                "SSRF020",
                Severity.HIGH,
                "IP literal host not allowed",
                "IP literal hosts are disabled to reduce SSRF to internal services.",
                ip=str(c.ip),
            )
        if c.ip is not None and _is_private_ip(c.ip) and not policy.allow_private_network:
            add(
                "SSRF021",
                Severity.CRITICAL,
                "Private/reserved IP target",
                "Host resolves to private, loopback, link-local, multicast, reserved, or "
            "unspecified IP space.",
                ip=str(c.ip),
            )
    else:
        # hostname-based checks
        if not policy.allowed_hosts:
            add(
                "SSRF030",
                Severity.HIGH,
                "No host allowlist configured",
                "Policy has no allowed_hosts; refusing hostname-based destination by default.",
                host=c.hostname,
            )
        elif not _host_matches_allowlist(c.hostname, policy.allowed_hosts):
            add(
                "SSRF030",
                Severity.HIGH,
                "Host not in allowlist",
                f"Host '{c.hostname}' does not match allowed host patterns.",
                host=c.hostname,
                allowed_hosts=policy.allowed_hosts,
            )

        # Block obvious localhost aliases/suffixes even if allowlist is misconfigured.
        localhost_names = {"localhost", "localhost.localdomain"}
        if c.hostname in localhost_names and not policy.allow_private_network:
            add(
                "SSRF022",
                Severity.CRITICAL,
                "Localhost hostname target",
                "Hostname targets localhost; blocked unless private-network access is explicitly "
            "allowed.",
                host=c.hostname,
            )
        if c.hostname.endswith(".localhost") and not policy.allow_private_network:
            add(
                "SSRF022",
                Severity.CRITICAL,
                "Localhost-suffix hostname target",
                "Hostname is under .localhost; blocked unless private-network access is explicitly "
            "allowed.",
                host=c.hostname,
            )
        if c.hostname.endswith(".internal") and not policy.allow_private_network:
            add(
                "SSRF023",
                Severity.HIGH,
                "Internal-suffix hostname target",
                "Hostname ends with .internal; blocked unless private-network access is explicitly "
            "allowed.",
                host=c.hostname,
            )

    if len(raw) > policy.max_url_length:
        add(
            "SSRF040",
            Severity.MEDIUM,
            "URL too long",
            f"URL length {len(raw)} exceeds max_url_length {policy.max_url_length}.",
            length=len(raw),
            max_url_length=policy.max_url_length,
        )

    # Path/query suspicious markers (defense-in-depth; encoded CRLF is high-signal).
    raw_lower = raw.lower()
    if "%0d" in raw_lower or "%0a" in raw_lower:
        add(
            "SSRF041",
            Severity.HIGH,
            "CRLF percent-encoding in URL",
            "URL contains CRLF percent-encoding which can enable request splitting in downstream "
            "clients.",
        )
    if "%40" in raw_lower.split("@")[-1].split("/")[0]:
        # encoded @ in authority/host area is a parser confusion signal
        add(
            "SSRF042",
            Severity.MEDIUM,
            "Encoded @ in authority",
            "Authority contains encoded @ which may indicate parser differential bypass attempt.",
        )

    verdict = Verdict.DENY if findings else Verdict.ALLOW
    return Decision(url=raw, normalized=normalized, verdict=verdict, findings=findings)


def evaluate_urls(urls: list[str], policy: Policy) -> list[Decision]:
    return [evaluate_url(u, policy) for u in urls]
