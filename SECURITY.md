# Security Policy

**Project:** baysoz-ssrfbound  
**Maintainer:** Baysöz Labs <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Please report security issues privately to **baysozlabs@proton.me**.

Include:
- affected version (`baysoz-ssrfbound --version`)
- reproduction input (URL/policy JSON)
- expected vs actual decision
- impact assessment (bypass class)

Do not open public issues for exploitable bypasses before a fix is available.

## Security model

- The tool is offline and makes no network requests.
- Inputs (URLs, policy JSON files) are treated as untrusted.
- The canonicalizer rejects ambiguous/malformed inputs by default (`SSRF000`).
- Policy loading is strict about unknown keys to avoid silent insecure misconfiguration.
- Dependencies: Python standard library only.

## Hardening notes

`baysoz-ssrfbound` is a policy oracle, not a complete SSRF defense. Production defenses should also include:
- DNS resolution checks at connect time (rebinding defense)
- redirect re-validation per hop
- network egress controls / deny private CIDRs at firewall/VPC level
- response size/time limits
- protocol/client allowlisting
