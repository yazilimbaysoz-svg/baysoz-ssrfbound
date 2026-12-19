from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __author__, __email__, __version__
from .evaluator import evaluate_url
from .model import Decision, Policy, Verdict
from .sarif import to_sarif
from .witness import adversarial_witnesses

BANNER = f"baysoz-ssrfbound {__version__} — by {__author__} <{__email__}>"


def _load_policy(path: str | None) -> Policy:
    if not path:
        return Policy()
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("policy JSON must be an object")
    return Policy.from_dict(data)


def _read_urls(args: argparse.Namespace) -> list[str]:
    urls: list[str] = []
    if args.url:
        urls.extend(args.url)
    if args.input:
        for line in Path(args.input).read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            urls.append(s)
    if not urls and not args.witness:
        raise ValueError("no URLs provided (use --url, --input, or --witness)")
    return urls


def _decision_exit(decisions: list[Decision], strict: bool) -> int:
    denied = [d for d in decisions if d.verdict == Verdict.DENY]
    if denied:
        return 2
    if strict and not decisions:
        return 1
    return 0


def _format_text(decisions: list[Decision]) -> str:
    lines: list[str] = []
    for d in decisions:
        lines.append(f"[{d.verdict.value.upper()}] {d.url}")
        if d.normalized:
            lines.append(f"  normalized: {d.normalized}")
        for f in d.findings:
            lines.append(f"  - {f.rule_id} {f.severity.value} {f.title}: {f.message}")
        if not d.findings:
            lines.append("  - no findings")
    allow = sum(1 for d in decisions if d.verdict == Verdict.ALLOW)
    deny = sum(1 for d in decisions if d.verdict == Verdict.DENY)
    lines.append(f"summary: total={len(decisions)} allow={allow} deny={deny}")
    return "\n".join(lines)


def cmd_check(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    urls = _read_urls(args)
    decisions = [evaluate_url(u, policy) for u in urls]
    return _emit(decisions, args)


def cmd_witness(args: argparse.Namespace) -> int:
    policy = _load_policy(args.policy)
    cases = adversarial_witnesses(policy)
    decisions = [evaluate_url(c.url, policy) for c in cases]
    # attach witness metadata in JSON mode via a side-channel: print as text/json/sarif normally
    if args.format == "text":
        lines: list[str] = []
        for case, decision in zip(cases, decisions, strict=True):
            lines.append(f"[{decision.verdict.value.upper()}] {case.name}: {case.url}")
            lines.append(f"  expected: {case.expected_rule}  {case.description}")
            if decision.normalized:
                lines.append(f"  normalized: {decision.normalized}")
            for f in decision.findings:
                lines.append(f"  - {f.rule_id} {f.severity.value} {f.title}")
            if not decision.findings:
                lines.append("  - no findings")
        allow = sum(1 for d in decisions if d.verdict == Verdict.ALLOW)
        deny = sum(1 for d in decisions if d.verdict == Verdict.DENY)
        lines.append(f"summary: total={len(decisions)} allow={allow} deny={deny}")
        sys.stdout.write("\n".join(lines) + "\n")
        return _decision_exit(decisions, strict=False)

    if args.format == "json":
        payload = []
        for case, decision in zip(cases, decisions, strict=True):
            item = decision.to_dict()
            item["witness"] = {
                "name": case.name,
                "expected_rule": case.expected_rule,
                "description": case.description,
            }
            payload.append(item)
        out = {
            "tool": "baysoz-ssrfbound",
            "version": __version__,
            "author": __author__,
            "email": __email__,
            "mode": "witness",
            "decisions": payload,
        }
        sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
        return _decision_exit(decisions, strict=False)

    # sarif
    sys.stdout.write(json.dumps(to_sarif(decisions), indent=2, ensure_ascii=False) + "\n")
    return _decision_exit(decisions, strict=False)


def cmd_policy_template(_args: argparse.Namespace) -> int:
    policy = Policy(
        allowed_schemes=["https"],
        allowed_hosts=["api.example.com", "*.assets.example.com"],
        allowed_ports=[443],
        allow_userinfo=False,
        allow_ip_literals=False,
        allow_private_network=False,
        allow_redirects=False,
        max_url_length=2048,
        max_redirects=0,
        forbid_backslash=True,
        forbid_confusable_host=True,
        require_port_match=True,
    )
    sys.stdout.write(json.dumps(policy.to_dict(), indent=2, ensure_ascii=False) + "\n")
    return 0


def _emit(decisions: list[Decision], args: argparse.Namespace) -> int:
    fmt = args.format
    if fmt == "text":
        sys.stdout.write(_format_text(decisions) + "\n")
    elif fmt == "json":
        out = {
            "tool": "baysoz-ssrfbound",
            "version": __version__,
            "author": __author__,
            "email": __email__,
            "decisions": [d.to_dict() for d in decisions],
        }
        sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
    elif fmt == "sarif":
        sys.stdout.write(json.dumps(to_sarif(decisions), indent=2, ensure_ascii=False) + "\n")
    else:
        raise ValueError(f"unknown format: {fmt}")
    return _decision_exit(decisions, strict=False)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="baysoz-ssrfbound",
        description=(
            "Offline SSRF URL-validation and fetch-policy oracle with adversarial witnesses "
            "and SARIF CI gates. By Baysöz Labs <baysozlabs@proton.me>."
        ),
    )
    p.add_argument("--version", action="version", version=BANNER)
    sub = p.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Evaluate one or more URLs against a fetch policy")
    check.add_argument("--url", action="append", help="URL to evaluate (repeatable)")
    check.add_argument("--input", help="File with URLs (one per line, # comments allowed)")
    check.add_argument("--policy", help="Policy JSON file path")
    check.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    check.set_defaults(func=cmd_check)

    witness = sub.add_parser("witness", help="Run built-in adversarial SSRF witness corpus")
    witness.add_argument("--policy", help="Policy JSON file path")
    witness.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    witness.set_defaults(func=cmd_witness)

    tpl = sub.add_parser("policy-template", help="Print a starter policy JSON")
    tpl.set_defaults(func=cmd_policy_template)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
