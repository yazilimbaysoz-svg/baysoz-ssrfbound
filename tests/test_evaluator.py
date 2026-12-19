from baysoz_ssrfbound.evaluator import evaluate_url
from baysoz_ssrfbound.model import Policy, Verdict


def policy():
    return Policy(
        allowed_schemes=["https"],
        allowed_hosts=["api.example.com", "*.assets.example.com"],
        allowed_ports=[443],
    )


def test_allows_exact_allowlisted_host():
    d = evaluate_url("https://api.example.com/v1/data", policy())
    assert d.verdict == Verdict.ALLOW
    assert d.findings == []


def test_allows_wildcard_suffix():
    d = evaluate_url("https://img.assets.example.com/a.png", policy())
    assert d.verdict == Verdict.ALLOW


def test_denies_non_allowlisted_host():
    d = evaluate_url("https://evil.com/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF030" for f in d.findings)


def test_denies_userinfo_confusion():
    d = evaluate_url("https://api.example.com@127.0.0.1/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF012" for f in d.findings)


def test_denies_decimal_loopback():
    d = evaluate_url("https://2130706433/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_hex_loopback():
    d = evaluate_url("https://0x7f000001/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_octal_loopback():
    d = evaluate_url("https://0177.0.0.1/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_ipv6_loopback():
    d = evaluate_url("https://[::1]/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_mapped_ipv6_loopback():
    d = evaluate_url("https://[::ffff:127.0.0.1]/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_metadata_ip_by_scheme_and_ip_rules():
    p = policy()
    p.allowed_schemes = ["https", "http"]
    p.allow_ip_literals = True
    d = evaluate_url("http://169.254.169.254/latest/meta-data/", p)
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF021" for f in d.findings)


def test_denies_disallowed_scheme():
    d = evaluate_url("http://api.example.com/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF010" for f in d.findings)


def test_denies_disallowed_port():
    d = evaluate_url("https://api.example.com:8443/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF011" for f in d.findings)


def test_denies_localhost_hostname():
    p = policy()
    p.allowed_hosts = ["localhost"]
    d = evaluate_url("https://localhost/", p)
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF022" for f in d.findings)


def test_denies_backslash_differential():
    d = evaluate_url("https://api.example.com\\@127.0.0.1/", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF002" for f in d.findings)


def test_denies_crlf_encoding():
    d = evaluate_url("https://api.example.com/%0d%0aX:1", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF041" for f in d.findings)


def test_denies_parse_failure():
    d = evaluate_url("file:///etc/passwd", policy())
    assert d.verdict == Verdict.DENY
    assert any(f.rule_id == "SSRF000" for f in d.findings)


def test_allows_private_when_policy_explicitly_allows():
    p = Policy(
        allowed_schemes=["http", "https"],
        allowed_hosts=[],
        allowed_ports=[80, 443],
        allow_ip_literals=True,
        allow_private_network=True,
    )
    d = evaluate_url("http://127.0.0.1:80/health", p)
    assert d.verdict == Verdict.ALLOW
