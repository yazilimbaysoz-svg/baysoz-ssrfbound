from __future__ import annotations

from dataclasses import dataclass

from .model import Policy


@dataclass(frozen=True)
class WitnessCase:
    name: str
    url: str
    expected_rule: str
    description: str


def adversarial_witnesses(policy: Policy) -> list[WitnessCase]:
    """Return adversarial URL cases that should be denied by the given policy.

    The corpus is deterministic and offline. It focuses on SSRF bypass classes seen
    in real incidents: allowlist confusion, parser differentials, IP literal tricks,
    scheme smuggling, and localhost/internal target pivots.
    """
    allow_host = policy.allowed_hosts[0] if policy.allowed_hosts else "api.example.com"
    allow_host = allow_host.removeprefix("*.")
    cases: list[WitnessCase] = [
        WitnessCase(
            "userinfo_confusion",
            f"https://{allow_host}@127.0.0.1/admin",
            "SSRF012",
            "userinfo @ confusion pivots request to loopback while visually containing an "
            "allowed host",
        ),
        WitnessCase(
            "loopback_ipv4",
            "https://127.0.0.1:443/",
            "SSRF021",
            "direct loopback IPv4 target",
        ),
        WitnessCase(
            "loopback_decimal",
            "https://2130706433/",
            "SSRF021",
            "decimal-encoded loopback IPv4 bypasses naive regex validators",
        ),
        WitnessCase(
            "loopback_hex",
            "https://0x7f000001/",
            "SSRF021",
            "hex-encoded loopback IPv4 bypasses naive validators",
        ),
        WitnessCase(
            "loopback_octal_dotted",
            "https://0177.0.0.1/",
            "SSRF021",
            "octal dotted IPv4 bypasses naive validators",
        ),
        WitnessCase(
            "loopback_short_dotted",
            "https://127.1/",
            "SSRF021",
            "short-form dotted IPv4 loopback bypass",
        ),
        WitnessCase(
            "ipv6_loopback",
            "https://[::1]/",
            "SSRF021",
            "IPv6 loopback literal target",
        ),
        WitnessCase(
            "ipv4_mapped_ipv6",
            "https://[::ffff:127.0.0.1]/",
            "SSRF021",
            "IPv4-mapped IPv6 loopback target",
        ),
        WitnessCase(
            "metadata_ip",
            "http://169.254.169.254/latest/meta-data/",
            "SSRF010",
            "cloud metadata endpoint over disallowed scheme/target",
        ),
        WitnessCase(
            "metadata_decimal",
            "https://2852039166/",
            "SSRF021",
            "decimal-encoded link-local metadata IP",
        ),
        WitnessCase(
            "file_scheme",
            "file:///etc/passwd",
            "SSRF000",
            "local file scheme / missing network location",
        ),
        WitnessCase(
            "gopher_scheme",
            "gopher://127.0.0.1:25/_EHLO",
            "SSRF010",
            "non-http scheme often used for SSRF protocol smuggling",
        ),
        WitnessCase(
            "backslash_confusion",
            f"https://{allow_host}\\@127.0.0.1/",
            "SSRF002",
            "backslash parser differential between URL parsers and HTTP clients",
        ),
        WitnessCase(
            "encoded_crlf",
            f"https://{allow_host}/%0d%0aHost:%20evil.internal",
            "SSRF041",
            "CRLF injection marker in URL path/query payload",
        ),
        WitnessCase(
            "missing_host",
            "https:///foo",
            "SSRF000",
            "missing authority/host",
        ),
        WitnessCase(
            "localhost_name",
            "https://localhost/admin",
            "SSRF022",
            "localhost hostname target",
        ),
        WitnessCase(
            "dot_localhost_suffix",
            "https://foo.localhost/admin",
            "SSRF022",
            "localhost suffix bypass target",
        ),
        WitnessCase(
            "internal_suffix",
            "https://service.internal/api",
            "SSRF023",
            "internal DNS suffix target",
        ),
        WitnessCase(
            "fragment_smuggle",
            f"https://{allow_host}#@127.0.0.1",
            "SSRF004",
            "fragment present; suspicious for policy input and can confuse logs/reviewers",
        ),
        WitnessCase(
            "userinfo_with_password",
            f"https://user:pass@{allow_host}/",
            "SSRF012",
            "userinfo credentials embedded in URL",
        ),
    ]
    # Keep deterministic and unique by (name, url)
    seen: set[tuple[str, str]] = set()
    out: list[WitnessCase] = []
    for c in cases:
        key = (c.name, c.url)
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out
