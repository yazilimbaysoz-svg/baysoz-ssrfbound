from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*$")
_HOST_ALLOWED_RE = re.compile(r"^[a-z0-9._\-\[\]:]+$")
# suspicious confusables often used in SSRF/redirect bypasses; not exhaustive but high-signal
_CONFUSABLES = {
    "\u2044",  # fraction slash
    "\u2215",  # division slash
    "\uFF0F",  # fullwidth solidus
    "\uFF3C",  # fullwidth reverse solidus
    "\u29F8",  # big solidus
    "\uFF0E",  # fullwidth full stop
    "\u3002",  # ideographic full stop
    "\uFF1A",  # fullwidth colon
    "\uFF20",  # fullwidth commercial at
    "\u2024",  # one dot leader
    "\u2025",  # two dot leader
}


@dataclass(frozen=True)
class CanonicalURL:
    raw: str
    scheme: str
    username: str
    password: str
    hostname: str
    port: int | None
    path: str
    query: str
    fragment: str
    normalized: str
    host_is_ip: bool
    ip: ipaddress._BaseAddress | None
    ascii_hostname: str
    has_confusable: bool
    has_backslash: bool
    has_control: bool


class CanonicalizeError(ValueError):
    pass


def _decode_percent_minimal(value: str) -> str:
    # Conservative: only decode unreserved bytes for host comparison; leave path/query intact.
    out: list[str] = []
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "%" and i + 2 < len(value):
            hx = value[i + 1 : i + 3]
            if re.fullmatch(r"[0-9A-Fa-f]{2}", hx):
                b = int(hx, 16)
                is_unreserved = (
                    0x30 <= b <= 0x39
                    or 0x41 <= b <= 0x5A
                    or 0x61 <= b <= 0x7A
                    or b in (45, 46, 95, 126)
                )
                if is_unreserved:
                    out.append(chr(b))
                else:
                    out.append("%" + hx.upper())
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_hostport(netloc: str, scheme: str) -> tuple[str, int | None, str, str]:
    userinfo = ""
    hostport = netloc
    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
    username = ""
    password = ""
    if userinfo:
        if ":" in userinfo:
            username, password = userinfo.split(":", 1)
        else:
            username = userinfo
    # IPv6 literal
    if hostport.startswith("["):
        m = re.match(r"^\[(?P<host>[^\]]+)\](?::(?P<port>\d+))?$", hostport)
        if not m:
            raise CanonicalizeError("malformed IPv6 host literal")
        host = m.group("host")
        port_s = m.group("port")
    else:
        # handle malformed multiple colons as invalid host unless plain IPv6 without brackets
        if hostport.count(":") > 1:
            # ambiguous; treat as invalid for SSRF safety
            raise CanonicalizeError("ambiguous host:port with multiple colons")
        if ":" in hostport:
            host, port_s = hostport.rsplit(":", 1)
        else:
            host, port_s = hostport, None
    if port_s is not None:
        if not port_s.isdigit():
            raise CanonicalizeError("invalid port")
        port = int(port_s)
        if port < 1 or port > 65535:
            raise CanonicalizeError("port out of range")
    else:
        port = _default_port(scheme)
    host = host.strip()
    return host, port, username, password


def _default_port(scheme: str) -> int | None:
    return {"http": 80, "https": 443}.get(scheme)


def _normalize_hostname(host: str) -> tuple[str, str, bool, ipaddress._BaseAddress | None]:
    raw_host = host
    host = host.strip().lower().rstrip(".")
    if not host:
        raise CanonicalizeError("empty host")
    host = _decode_percent_minimal(host)
    # remove brackets for ipaddress parsing
    ip_obj: ipaddress._BaseAddress | None = None
    is_ip = False
    ip_candidate = host
    try:
        # IPv4-mapped/decimal/hex/octal forms: ipaddress is strict; handle common bypass forms.
        ip_obj = _parse_ip_flex(ip_candidate)
        is_ip = True
        ascii_host = str(ip_obj)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            ascii_host = "[" + ascii_host + "]"
        return ascii_host, raw_host, is_ip, ip_obj
    except ValueError:
        pass

    # IDNA normalization
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError as exc:
        raise CanonicalizeError(f"invalid IDNA host: {exc}") from exc
    if not ascii_host:
        raise CanonicalizeError("empty host after IDNA normalization")
    if any(ord(c) > 127 for c in ascii_host):
        raise CanonicalizeError("non-ascii host after IDNA normalization")
    if not _HOST_ALLOWED_RE.fullmatch(ascii_host):
        raise CanonicalizeError("host contains invalid characters")
    labels = ascii_host.split(".")
    for label in labels:
        if not label:
            raise CanonicalizeError("empty host label")
        if len(label) > 63:
            raise CanonicalizeError("host label too long")
        if label.startswith("-") or label.endswith("-"):
            # RFC violation; reject as suspicious for allowlist matching
            raise CanonicalizeError("host label has invalid hyphen position")
    if len(ascii_host) > 253:
        raise CanonicalizeError("host too long")
    return ascii_host, raw_host, is_ip, ip_obj


def _parse_ip_flex(value: str) -> ipaddress._BaseAddress:
    # Standard forms first
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        pass

    # IPv4 integer/hex/octal/dotted-variant forms commonly abused in SSRF.
    # Examples: 2130706433, 0x7f000001, 0177.0.0.1, 127.1, 127.0.1
    is_ipv4ish = (
        (re.fullmatch(r"[0-9a-fA-FxXoO\.]+", value) and "." in value)
        or value.lower().startswith("0x")
        or value.isdigit()
        or bool(re.fullmatch(r"0[0-7]+", value))
    )
    if is_ipv4ish:
        # dotted forms
        if "." in value:
            parts = value.split(".")
            if len(parts) > 4:
                raise ValueError("invalid IPv4")
            nums: list[int] = []
            for part in parts:
                nums.append(_parse_ipv4_piece(part))
            if len(nums) == 1:
                n = nums[0]
            elif len(nums) == 2:
                n = (nums[0] << 24) + (nums[1] & 0xFFFFFF)
            elif len(nums) == 3:
                n = (nums[0] << 24) + ((nums[1] & 0xFF) << 16) + (nums[2] & 0xFFFF)
            else:
                n = (
                    (nums[0] << 24)
                    + ((nums[1] & 0xFF) << 16)
                    + ((nums[2] & 0xFF) << 8)
                    + (nums[3] & 0xFF)
                )
            if n < 0 or n > 0xFFFFFFFF:
                raise ValueError("invalid IPv4 integer")
            return ipaddress.IPv4Address(n)
        # single integer
        n = _parse_ipv4_piece(value)
        if n < 0 or n > 0xFFFFFFFF:
            raise ValueError("invalid IPv4 integer")
        return ipaddress.IPv4Address(n)
    raise ValueError("not an IP")


def _parse_ipv4_piece(part: str) -> int:
    if not part:
        raise ValueError("empty IPv4 part")
    if re.fullmatch(r"0x[0-9a-fA-F]+", part):
        n = int(part, 16)
    elif re.fullmatch(r"0[0-7]*", part) and len(part) > 1:
        # octal like 0177
        n = int(part, 8)
    elif part.isdigit():
        n = int(part, 10)
    else:
        raise ValueError("invalid IPv4 part")
    if n < 0 or n > 0xFFFFFFFF:
        raise ValueError("IPv4 part out of range")
    return n


def canonicalize_url(raw: str) -> CanonicalURL:
    if raw is None:
        raise CanonicalizeError("url is required")
    if not isinstance(raw, str):
        raise CanonicalizeError("url must be a string")
    raw = raw.strip()
    if not raw:
        raise CanonicalizeError("url is empty")
    has_control = bool(_CONTROL_RE.search(raw))
    has_backslash = "\\" in raw
    has_confusable = any(c in raw for c in _CONFUSABLES) or any(
        unicodedata.category(c) in {"Cf", "Cc"} and c not in ("\t",) for c in raw
    )

    # Reject whitespace inside; common parser differential vector.
    if any(c.isspace() for c in raw):
        raise CanonicalizeError("url contains whitespace")

    # urlsplit treats backslashes oddly in some cases; preserve raw but parse safely
    candidate = raw.replace("\\", "/") if has_backslash else raw
    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise CanonicalizeError(f"invalid URL: {exc}") from exc

    scheme = (parts.scheme or "").lower()
    if not scheme or not _SCHEME_RE.fullmatch(scheme):
        raise CanonicalizeError("missing or invalid scheme")
    if not parts.netloc:
        # catches file:/etc/passwd, mailto:, etc.
        raise CanonicalizeError("missing network location")

    try:
        host, port, username, password = _parse_hostport(parts.netloc, scheme)
    except ValueError as exc:
        raise CanonicalizeError(str(exc)) from exc

    ascii_host, _raw_host, host_is_ip, ip_obj = _normalize_hostname(host)
    path = parts.path or "/"
    # Normalize dot segments conservatively.
    path = _normalize_path(path)
    query = parts.query
    fragment = parts.fragment

    netloc = ascii_host
    if port is not None and port != _default_port(scheme):
        netloc = f"{ascii_host}:{port}"
    # Rebuild normalized URL without userinfo/fragment.
    normalized = f"{scheme}://{netloc}{path}"
    if query:
        normalized += f"?{query}"

    return CanonicalURL(
        raw=raw,
        scheme=scheme,
        username=username,
        password=password,
        hostname=ascii_host.lower().strip("[]"),
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        normalized=normalized,
        host_is_ip=host_is_ip,
        ip=ip_obj,
        ascii_hostname=ascii_host,
        has_confusable=has_confusable,
        has_backslash=has_backslash,
        has_control=has_control,
    )


def _normalize_path(path: str) -> str:
    # Collapse duplicate slashes and dot segments.
    # Preserve leading slash.
    if not path.startswith("/"):
        path = "/" + path
    segments = path.split("/")
    out: list[str] = []
    for seg in segments:
        if seg in ("", "."):
            continue
        if seg == "..":
            if out:
                out.pop()
            continue
        out.append(seg)
    normalized = "/" + "/".join(out)
    if path.endswith("/") and not normalized.endswith("/"):
        normalized += "/"
    return normalized
