# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-19

### Added
- Initial release by Baysöz Labs <baysozlabs@proton.me>.
- Strict offline URL canonicalizer with IPv4 decimal/hex/octal/short-dotted and IPv6 parsing.
- SSRF fetch-policy evaluator with deny-by-default rules (SSRF000-SSRF042).
- Built-in adversarial witness corpus for red-team regression.
- Text, JSON, and SARIF 2.1.0 outputs.
- CLI commands: `check`, `witness`, `policy-template`.
- CI workflow with pytest, ruff, and semgrep gates.
