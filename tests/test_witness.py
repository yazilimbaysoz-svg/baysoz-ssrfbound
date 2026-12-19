from baysoz_ssrfbound.evaluator import evaluate_url
from baysoz_ssrfbound.model import Policy, Verdict
from baysoz_ssrfbound.witness import adversarial_witnesses


def test_witness_corpus_is_non_empty():
    cases = adversarial_witnesses(Policy(allowed_hosts=["api.example.com"]))
    assert len(cases) >= 15


def test_all_witnesses_are_denied_under_safe_policy():
    policy = Policy(
        allowed_schemes=["https"],
        allowed_hosts=["api.example.com"],
        allowed_ports=[443],
        allow_userinfo=False,
        allow_ip_literals=False,
        allow_private_network=False,
    )
    for case in adversarial_witnesses(policy):
        d = evaluate_url(case.url, policy)
        assert d.verdict == Verdict.DENY, f"{case.name} unexpectedly allowed: {case.url}"


def test_witness_names_unique():
    cases = adversarial_witnesses(Policy(allowed_hosts=["api.example.com"]))
    names = [c.name for c in cases]
    assert len(names) == len(set(names))
