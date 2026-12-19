# Plan — baysoz-ssrfbound

**Owner:** Baysöz Labs <baysozlabs@proton.me>

## Goal
Ship an offline SSRF URL-validation/fetch-policy oracle with adversarial witnesses and SARIF CI gates.

## Delivered (v0.1.0)
- [x] Market research and architecture docs
- [x] Strict canonicalizer (scheme/host/port/path, IDNA, IP literal forms)
- [x] Policy evaluator with deny-by-default rules
- [x] Adversarial witness corpus
- [x] CLI (`check`, `witness`, `policy-template`) with text/JSON/SARIF
- [x] Pytest suite, ruff, semgrep clean
- [x] CI workflow and packaging metadata

## Next (v0.2+)
- [ ] Optional redirect-chain simulation input (URL list with hop semantics)
- [ ] Optional DNS-answer oracle input file for offline rebinding analysis
- [ ] Policy packs for common environments (webhook, image-proxy, LLM-fetcher)
- [ ] JSON Schema for policy file
- [ ] More confusable-homograph detection (Unicode ICU-style skeleton) behind optional extra
