# Architecture — baysoz-ssrfbound

**Author:** Baysöz Labs <baysozlabs@proton.me>

## Overview

`baysoz-ssrfbound` is a small, deterministic offline oracle. It parses and canonicalizes a URL, evaluates it against an explicit fetch policy, and emits findings.

```text
          +-------------------+
URL(s) --->| canonicalize.py   |--- CanonicalURL (scheme/host/ip/port/path/flags)
          +-------------------+
                    |
                    v
          +-------------------+      +------------------+
Policy -->| evaluator.py      |----->| Decision         |
(JSON)    |  - rule checks    |      |  - verdict       |
          |  - IP classification|    |  - findings[]    |
          +-------------------+      +------------------+
                    |                         |
                    |                         +--> text / json (cli.py)
                    |                         +--> sarif.py (SARIF 2.1.0)
                    v
          +-------------------+
          | witness.py        |  built-in adversarial corpus for regression/red-team
          +-------------------+
```

## Modules

- `model.py` — data model: `Policy`, `Finding`, `Decision`, `Severity`, `Verdict`.
- `canonicalize.py` — strict parser/canonicalizer. Rejects ambiguous forms and normalizes:
  - lowercases scheme/host; strips trailing dot.
  - IDNA host normalization.
  - default ports (http=80, https=443) and explicit port validation.
  - path dot-segment collapse.
  - flexible IPv4 parsing (decimal/hex/octal/short dotted) to catch bypass forms.
  - IPv6 / IPv4-mapped IPv6 parsing via `ipaddress`.
  - flags: control chars, backslash, Unicode confusables/format chars.
- `evaluator.py` — policy engine. Produces rule findings (SSRF000-SSRF042). Private/reserved IP classification uses Python `ipaddress` semantics plus IPv4-mapped/sixtofour/teredo handling.
- `witness.py` — deterministic adversarial cases mapped to expected rule classes.
- `sarif.py` — SARIF 2.1.0 emitter for CI code scanning / artifact ingestion.
- `cli.py` — argparse CLI: `check`, `witness`, `policy-template`.

## Rule IDs

| Rule | Severity | Meaning |
|---|---|---|
| SSRF000 | high | Parse/canonicalization failure (unsafe/ambiguous URL) |
| SSRF001 | high | Control characters |
| SSRF002 | high | Backslash parser differential |
| SSRF003 | high | Unicode confusable/format characters |
| SSRF004 | low | Fragment present |
| SSRF010 | high | Scheme not allowed |
| SSRF011 | high/medium | Port not allowed / unresolved |
| SSRF012 | high | Userinfo present |
| SSRF020 | high | IP literal not allowed |
| SSRF021 | critical | Private/loopback/link-local/reserved IP |
| SSRF022 | critical | localhost / *.localhost hostname |
| SSRF023 | high | *.internal hostname |
| SSRF030 | high | Host not in allowlist / no allowlist |
| SSRF040 | medium | URL too long |
| SSRF041 | high | CRLF percent-encoding |
| SSRF042 | medium | Encoded @ in authority |

## Trust Boundary

The tool treats input URLs as untrusted. It never performs DNS or HTTP. It is safe to run on attacker-controlled payloads in CI.

## Extensibility

- New rules: add to `evaluator.py`, add metadata to `sarif.py`, add tests/witness cases.
- New policy fields: extend `Policy.from_dict` with explicit validation to avoid silent misconfiguration.
- Future: optional DNS-resolution oracle mode could be added as a separate explicit command (not default) to preserve offline determinism.
