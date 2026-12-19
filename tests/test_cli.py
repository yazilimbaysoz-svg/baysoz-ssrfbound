import json
import subprocess
import sys
from pathlib import Path


def run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "baysoz_ssrfbound.cli", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=False,
    )


def test_version_contains_branding(tmp_path: Path):
    # run from repo root by using package on sys.path via python -m with cwd=repo
    repo = Path(__file__).resolve().parents[1]
    r = run("--version", cwd=repo)
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_help_contains_branding():
    repo = Path(__file__).resolve().parents[1]
    r = run("--help", cwd=repo)
    assert r.returncode == 0
    assert "Baysöz Labs" in r.stdout
    assert "baysozlabs@proton.me" in r.stdout


def test_check_json_denies_bad_url(tmp_path: Path):
    repo = Path(__file__).resolve().parents[1]
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "allowed_schemes": ["https"],
                "allowed_hosts": ["api.example.com"],
                "allowed_ports": [443],
            }
        ),
        encoding="utf-8",
    )
    r = run(
        "check",
        "--policy",
        str(policy),
        "--url",
        "https://127.0.0.1/",
        "--format",
        "json",
        cwd=repo,
    )
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["author"] == "Baysöz Labs"
    assert data["decisions"][0]["verdict"] == "deny"


def test_check_allows_good_url(tmp_path: Path):
    repo = Path(__file__).resolve().parents[1]
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "allowed_schemes": ["https"],
                "allowed_hosts": ["api.example.com"],
                "allowed_ports": [443],
            }
        ),
        encoding="utf-8",
    )
    r = run(
        "check",
        "--policy",
        str(policy),
        "--url",
        "https://api.example.com/v1/ok",
        "--format",
        "json",
        cwd=repo,
    )
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["decisions"][0]["verdict"] == "allow"


def test_witness_emits_sarif():
    repo = Path(__file__).resolve().parents[1]
    r = run("witness", "--format", "sarif", cwd=repo)
    assert r.returncode == 2
    data = json.loads(r.stdout)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "baysoz-ssrfbound"
    assert data["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert len(data["runs"][0]["results"]) > 5


def test_policy_template_is_valid_json():
    repo = Path(__file__).resolve().parents[1]
    r = run("policy-template", cwd=repo)
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data["allowed_schemes"] == ["https"]
    assert data["allow_ip_literals"] is False
