# baysoz-ssrfbound

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-ssrfbound/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-ssrfbound/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-6f42c1)](https://sarifweb.azurewebsites.net/)

Offline SSRF URL-validation and fetch-policy oracle with adversarial witnesses and deterministic SARIF CI gates.

**Built by Baysöz Labs** — <baysozlabs@proton.me> — https://github.com/yazilimbaysoz-svg

## Why

SSRF defenses fail when a validator parses a URL differently than the real HTTP client. `baysoz-ssrfbound` is a deterministic offline oracle for red teams and CI pipelines: it canonicalizes URLs, evaluates them against an explicit fetch policy, and emits actionable findings (text/JSON/SARIF) without making any network requests.

It catches common bypass classes:

- allowlist confusion via `userinfo@host`
- decimal/hex/octal/short-dotted IPv4 loopback literals
- IPv6 loopback and IPv4-mapped IPv6 targets
- localhost / `.localhost` / `.internal` hostnames
- scheme smuggling (`file`, `gopher`, etc.)
- backslash parser differentials and CRLF encoding markers
- missing/overly-broad policy configuration

## Install

```bash
uv venv
uv pip install -e .
```

Requires Python 3.13+.

## Usage

Create a policy:

```bash
baysoz-ssrfbound policy-template > policy.json
```

Check URLs:

```bash
baysoz-ssrfbound check --policy policy.json --url "https://api.example.com/v1/data"
baysoz-ssrfbound check --policy policy.json --url "https://2130706433/" --format json
baysoz-ssrfbound check --policy policy.json --input urls.txt --format sarif > results.sarif
```

Run the built-in adversarial witness corpus:

```bash
baysoz-ssrfbound witness --policy policy.json
baysoz-ssrfbound witness --policy policy.json --format sarif > ssrf-witness.sarif
```

Exit codes: `0` = all allowed/no deny findings, `2` = deny findings present, `1` = usage/config error.

## Policy model

```json
{
  "allowed_schemes": ["https"],
  "allowed_hosts": ["api.example.com", "*.assets.example.com"],
  "allowed_ports": [443],
  "allow_userinfo": false,
  "allow_ip_literals": false,
  "allow_private_network": false,
  "allow_redirects": false,
  "max_url_length": 2048,
  "max_redirects": 0,
  "forbid_backslash": true,
  "forbid_confusable_host": true,
  "require_port_match": true
}
```

Host allowlist supports exact hosts and `*.suffix` patterns. The default stance is deny-by-default.

## Architecture

```text
URL(s) + policy.json
        |
        v
  canonicalize.py   strict parse/normalize (IDNA, IP literal decode, dot-segments, flags)
        |
        v
  evaluator.py      rule engine (SSRF000-SSRF042) -> ALLOW/DENY + findings
        |
   +----+----+
   |         |
text/json  sarif.py (SARIF 2.1.0 for CI/code scanning)

witness.py provides a deterministic adversarial corpus for red-team regression.
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Real CLI output

```text
$ baysoz-ssrfbound --version
baysoz-ssrfbound 0.1.0 — by Baysöz Labs <baysozlabs@proton.me>

$ baysoz-ssrfbound --help
usage: baysoz-ssrfbound [-h] [--version] {check,witness,policy-template} ...

Offline SSRF URL-validation and fetch-policy oracle with adversarial witnesses and SARIF CI gates. By Baysöz Labs <baysozlabs@proton.me>.

positional arguments:
  {check,witness,policy-template}
    check               Evaluate one or more URLs against a fetch policy
    witness             Run built-in adversarial SSRF witness corpus
    policy-template     Print a starter policy JSON

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

$ baysoz-ssrfbound check --policy policy.json --url "https://api.example.com/v1/data" --url "https://2130706433/"
[ALLOW] https://api.example.com/v1/data
  normalized: https://api.example.com/v1/data
  - no findings
[DENY] https://2130706433/
  normalized: https://127.0.0.1/
  - SSRF020 high IP literal host not allowed: IP literal hosts are disabled to reduce SSRF to internal services.
  - SSRF021 critical Private/reserved IP target: Host resolves to private, loopback, link-local, multicast, reserved, or unspecified IP space.
summary: total=2 allow=1 deny=1

$ baysoz-ssrfbound witness --policy policy.json
[DENY] userinfo_confusion: https://api.example.com@127.0.0.1/admin
  expected: SSRF012  userinfo @ confusion pivots request to loopback while visually containing an allowed host
  normalized: https://127.0.0.1/admin
  - SSRF012 high Userinfo not allowed
  - SSRF020 high IP literal host not allowed
  - SSRF021 critical Private/reserved IP target
  - SSRF030 high Host not in allowlist
[DENY] loopback_ipv4: https://127.0.0.1:443/
  expected: SSRF021  direct loopback IPv4 target
  normalized: https://127.0.0.1/
  - SSRF020 high IP literal host not allowed
  - SSRF021 critical Private/reserved IP target
  - SSRF030 high Host not in allowlist
[DENY] loopback_decimal: https://2130706433/
  expected: SSRF021  decimal-encoded loopback IPv4 bypasses naive regex validators
  normalized: https://127.0.0.1/
  - SSRF020 high IP literal host not allowed
  - SSRF021 critical Private/reserved IP target
  - SSRF030 high Host not in allowlist
...
summary: total=20 allow=0 deny=20
```

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities to <baysozlabs@proton.me>.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>.
