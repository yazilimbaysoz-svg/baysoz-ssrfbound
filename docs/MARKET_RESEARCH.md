# Market Research — baysoz-ssrfbound

**Author:** Baysöz Labs <baysozlabs@proton.me>  
**Date:** 2026-12-19  
**Domain:** appsec-redteam / SSRF defense validation

## Problem

Server-Side Request Forgery (SSRF) remains one of the highest-impact web vulnerability classes because it turns a single URL fetch feature into an internal-network pivot: cloud metadata access (`169.254.169.254`), localhost admin panels, internal service discovery, and protocol smuggling via `gopher://` or malformed schemes. The failure mode is rarely "no validation"; it is **validation that disagrees with the parser/fetcher that eventually uses the URL**.

Real bypass classes repeatedly seen in bug bounty, cloud incidents, and CVE writeups:

- **Allowlist confusion:** `https://allowed.example@127.0.0.1/` passes naive "contains allowed host" checks.
- **IP literal encoding:** decimal (`2130706433`), hex (`0x7f000001`), octal dotted (`0177.0.0.1`), short dotted (`127.1`), IPv6-mapped (`::ffff:127.0.0.1`) evade regexes but resolve to loopback.
- **Parser differentials:** backslashes, encoded separators, and unusual authority forms are interpreted differently by validators vs HTTP clients.
- **Scheme smuggling:** `file:`, `gopher:`, `dict:`, `ftp:` bypass "starts with http" checks or hit unexpected clients.
- **Local/internal names:** `localhost`, `*.localhost`, and `*.internal` targets slip through host-suffix logic.
- **Redirect chains:** an allowed URL redirects to a private target (a second-stage policy gap).

## Ecosystem Scan

Existing public tools are useful but leave a gap for CI-grade, offline policy oracles:

| Project | Stars (observed) | Approach | Gap for red-team/CI policy validation |
|---|---:|---|---|
| `hahwul/smugglex` | ~137 | Rust scanner for HTTP request smuggling | Focuses on desync, not SSRF URL policy conformance |
| `danielthatcher/smuggles` | ~26 | Go smuggling scanner | Smuggling-specific; no URL allowlist oracle/SARIF policy model |
| `cujanovic/SSRF-Testing` | common reference | cheat sheet/payload list | Payloads, not deterministic evaluator with machine-readable gates |
| Custom app code / WAF rules | n/a | ad-hoc validators | Inconsistent parsing, no adversarial witness corpus, no SARIF evidence |

Observed via `gh search repos "request smuggling scanner"` (2026-12-19): request smuggling has active scanners, but there is no obvious small, offline, deterministic SSRF URL-policy oracle with SARIF output and a built-in adversarial witness corpus that can be dropped into CI next to fetcher allowlist code.

## Why This Is Needed (2026-2027)

1. **AI-generated fetchers increase attack surface.** 2026-era agent/tooling stacks routinely add "fetch URL" tools; a wrong validator becomes a privileged SSRF primitive.
2. **Cloud metadata hardening is not enough.** IMDSv2 helps on AWS but does not protect internal admin planes, Kubernetes APIs, Redis, or bespoke services.
3. **Policy drift.** Allowlists evolve; without a deterministic oracle and witness corpus, regressions slip in.
4. **Red-team reproducibility.** Teams need a stable "this URL must be denied by policy" witness set that produces CI artifacts (SARIF) and can be reviewed in PRs.

## Product Decision

`baysoz-ssrfbound` is an offline SSRF URL-validation and fetch-policy oracle. It does **not** perform network requests. It answers a narrower, CI-friendly question:

> Given a fetch policy and a URL, would a safe canonicalizer allow this destination? If not, why?

## Core Capabilities

- Strict URL canonicalization (scheme/host/port/path normalization, IDNA, dot-segment collapse).
- Dangerous-literal detection: decimal/hex/octal/short IPv4, IPv6 loopback, IPv4-mapped IPv6, localhost/internal names.
- Policy checks: scheme allowlist, host allowlist (exact + `*.suffix`), port allowlist, userinfo ban, IP-literal ban, private-network ban, length/CRLF/backslash/confusable controls.
- Built-in adversarial witness corpus (`witness` command) for red-team regression.
- Deterministic outputs: text, JSON, SARIF 2.1.0.
- Exit codes for CI: `0` allow/clean, `2` denied findings, `1` usage/config error.

## Non-Goals

- No live HTTP fetching/probing (offline by design; safe for CI).
- No DNS resolution (avoids network nondeterminism; DNS rebinding is a separate runtime control).
- No heavy dependencies or local LLMs.

## Differentiator

The combination of **safe canonicalization + adversarial witness corpus + SARIF CI gate + zero network dependency** makes this a practical red-team regression oracle, not just a payload list or a scanner.
