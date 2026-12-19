import pytest

from baysoz_ssrfbound.canonicalize import CanonicalizeError, canonicalize_url


def test_normalizes_https_url():
    c = canonicalize_url("HTTPS://API.Example.COM./v1?q=1")
    assert c.scheme == "https"
    assert c.hostname == "api.example.com"
    assert c.port == 443
    assert c.normalized == "https://api.example.com/v1?q=1"


def test_rejects_userinfo_in_parse_but_preserves_fields():
    c = canonicalize_url("https://user:pass@example.com/path")
    assert c.username == "user"
    assert c.password == "pass"  # noqa: S105
    assert c.hostname == "example.com"


def test_rejects_missing_scheme():
    with pytest.raises(CanonicalizeError):
        canonicalize_url("example.com/path")


def test_rejects_whitespace():
    with pytest.raises(CanonicalizeError):
        canonicalize_url("https://example.com/pa th")


def test_detects_backslash():
    c = canonicalize_url("https://example.com\\@127.0.0.1/")
    assert c.has_backslash is True


def test_parses_decimal_ipv4():
    c = canonicalize_url("https://2130706433/")
    assert c.host_is_ip is True
    assert str(c.ip) == "127.0.0.1"


def test_parses_hex_ipv4():
    c = canonicalize_url("https://0x7f000001/")
    assert c.host_is_ip is True
    assert str(c.ip) == "127.0.0.1"


def test_parses_octal_dotted_ipv4():
    c = canonicalize_url("https://0177.0.0.1/")
    assert c.host_is_ip is True
    assert str(c.ip) == "127.0.0.1"


def test_parses_short_dotted_ipv4():
    c = canonicalize_url("https://127.1/")
    assert c.host_is_ip is True
    assert str(c.ip) == "127.0.0.1"


def test_parses_ipv6_loopback():
    c = canonicalize_url("https://[::1]/")
    assert c.host_is_ip is True
    assert str(c.ip) == "::1"


def test_parses_ipv4_mapped_ipv6():
    c = canonicalize_url("https://[::ffff:127.0.0.1]/")
    assert c.host_is_ip is True
    assert c.ip is not None


def test_rejects_invalid_port():
    with pytest.raises(CanonicalizeError):
        canonicalize_url("https://example.com:99999/")


def test_rejects_ambiguous_multi_colon_host():
    with pytest.raises(CanonicalizeError):
        canonicalize_url("https://a:b:c/")


def test_normalizes_dot_segments():
    c = canonicalize_url("https://example.com/a/b/../c/./d")
    assert c.normalized == "https://example.com/a/c/d"
