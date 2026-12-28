"""Pure, deterministic input validators and normalizers for policy evaluation.

All validators follow zero-trust assumptions: inputs from AI agents are treated
as potentially hostile and normalized before evaluation without performing any
network I/O or side effects.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import unicodedata
from collections.abc import Sequence
from typing import Any
from urllib.parse import unquote, urlsplit

type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_MAX_ARG_DEPTH = 16
_MAX_UNQUOTE_ROUNDS = 5
_MAX_REGEX_LENGTH = 2048

# Safe tool identifiers: ASCII letters, digits, underscore, dot, colon, hyphen.
_SAFE_TOOL_NAME_RE = re.compile(r"\A[A-Za-z0-9_.:-]+\Z")
# Safe glob patterns: same safe tool characters plus '*' and '?'.
_SAFE_TOOL_GLOB_RE = re.compile(r"\A[A-Za-z0-9_.:*?-]+\Z")
# Control characters (C0/DEL) disallowed in argument keys and URL/path tokens.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
# Overlong UTF-8 percent-encodings historically used to smuggle '.' or '/' or '\'.
_OVERLONG_UTF8_RE = re.compile(
    r"%(?:c0%(?:ae|af)|c1%(?:9c|81)|e0%80%(?:ae|af))",
    re.IGNORECASE,
)
# Path traversal segment boundary: matches '..', '../...', '.../..', '..\...', etc.
_PATH_TRAVERSAL_SEGMENT_RE = re.compile(r"(?:\A|[\\/])\.\.(?:[\\/]|$)")
# NAT64 well-known prefix (RFC 6052) embedding IPv4 in the bottom 32 bits.
_NAT64_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")
# AWS EC2 IPv6 instance metadata endpoint.
_AWS_IMDS_IPV6 = ipaddress.IPv6Network("fd00:ec2::254/128")
_IPV4_LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")
_IPV6_LOOPBACK_NET = ipaddress.IPv6Network("::1/128")
_IPV4_LINK_LOCAL_NET = ipaddress.IPv4Network("169.254.0.0/16")
_IPV6_LINK_LOCAL_NET = ipaddress.IPv6Network("fe80::/10")

# Exact hostnames and domain suffixes commonly abused for SSRF / DNS rebinding.
_BLOCKED_REBINDING_HOSTS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "nip.io",
        "sslip.io",
        "xip.io",
        "rbndr.us",
        "1u.ms",
        "localtest.me",
        "lvh.me",
        "vcap.me",
        "lacolhost.com",
    }
)
_BLOCKED_REBINDING_SUFFIXES = tuple(f".{domain}" for domain in _BLOCKED_REBINDING_HOSTS)


def compile_tool_glob(pattern: str) -> re.Pattern[str]:
    """Validate a tool glob pattern and compile it to a case-sensitive regex."""
    if not pattern or not _SAFE_TOOL_GLOB_RE.match(pattern) or ".." in pattern:
        msg = (
            f"Invalid tool glob pattern '{pattern}': only ASCII letters, digits, "
            "'_', '.', ':', '-', '*', and '?' are permitted (no '..' or slashes)."
        )
        raise ValueError(msg)

    parts: list[str] = [r"\A"]
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    parts.append(r"\Z")
    return re.compile("".join(parts), re.DOTALL)


def _rewrite_strict_dollar_anchors(pattern: str) -> str:
    """Rewrite unescaped `$` anchors outside `[...]` character classes to `\\Z`."""
    out: list[str] = []
    idx = 0
    length = len(pattern)
    in_char_class = False
    class_start_idx = -1

    while idx < length:
        ch = pattern[idx]
        if ch == "\\" and idx + 1 < length:
            out.append(pattern[idx : idx + 2])
            idx += 2
            continue

        if in_char_class:
            if ch == "]" and idx > class_start_idx:
                in_char_class = False
            out.append(ch)
            idx += 1
            continue

        if ch == "[":
            in_char_class = True
            class_start_idx = idx + 2 if idx + 1 < length and pattern[idx + 1] == "^" else idx + 1
            out.append(ch)
            idx += 1
            continue

        if ch == "$":
            out.append(r"\Z")
            idx += 1
            continue

        out.append(ch)
        idx += 1

    return "".join(out)


def compile_arg_regex(pattern: str) -> re.Pattern[str]:
    """Validate and compile an argument regex pattern with strict `$` semantics."""
    if not pattern:
        raise ValueError("Regex pattern in 'arg_matches' must not be empty.")
    if len(pattern) > _MAX_REGEX_LENGTH:
        msg = f"Regex pattern exceeds maximum length of {_MAX_REGEX_LENGTH} characters."
        raise ValueError(msg)
    try:
        base = re.compile(pattern)
    except re.error as exc:
        msg = f"Invalid regex pattern '{pattern}': {exc}"
        raise ValueError(msg) from exc

    if base.flags & re.MULTILINE:
        return base
    strict_pattern = _rewrite_strict_dollar_anchors(pattern)
    return re.compile(strict_pattern) if strict_pattern != pattern else base


def parse_cidr_network(cidr: str) -> IPNetwork:
    """Strictly validate an IPv4 or IPv6 CIDR string (requiring explicit '/prefix')."""
    cleaned = cidr.strip()
    if not cleaned or "/" not in cleaned or cleaned != cidr:
        msg = f"Invalid CIDR '{cidr}': expected strict CIDR notation with '/prefix'."
        raise ValueError(msg)
    try:
        return ipaddress.ip_network(cleaned, strict=True)
    except ValueError as exc:
        msg = f"Invalid CIDR '{cidr}': {exc}"
        raise ValueError(msg) from exc


def normalize_path_prefix(prefix: str) -> str:
    """Validate and normalize an allowed POSIX directory/path prefix."""
    if not prefix or not prefix.startswith("/") or _CONTROL_CHAR_RE.search(prefix):
        msg = f"Invalid path prefix '{prefix}': must be a non-empty absolute POSIX path."
        raise ValueError(msg)
    if "\\" in prefix or contains_path_traversal(prefix):
        msg = f"Invalid path prefix '{prefix}': backslashes and '..' traversal are forbidden."
        raise ValueError(msg)
    return posixpath.normpath(prefix)


def validate_tool_name(tool_name: str) -> str | None:
    """Return a denial reason if `tool_name` is unsafe or malformed, else `None`."""
    if not tool_name or not _SAFE_TOOL_NAME_RE.match(tool_name) or ".." in tool_name:
        return "Denied malformed or unsafe tool name."
    return None


def _iter_decoded_variants(value: str) -> tuple[list[str], bool]:
    """Iteratively URL-unquote and NFKC-normalize `value`.

    Returns `(variants, excessive_encoding)` where `excessive_encoding` is True if
    percent-encoding depth exceeds `_MAX_UNQUOTE_ROUNDS` (indicating evasion).
    """
    variants: list[str] = [value, unicodedata.normalize("NFKC", value)]
    current = value
    for _ in range(_MAX_UNQUOTE_ROUNDS):
        decoded = unquote(current)
        if decoded == current:
            return variants, False
        variants.append(decoded)
        variants.append(unicodedata.normalize("NFKC", decoded))
        current = decoded

    still_encoded = unquote(current) != current
    return variants, still_encoded


def contains_path_traversal(value: str) -> bool:
    """Detect raw, URL-encoded, double-encoded, Unicode, or overlong path traversal."""
    if "\x00" in value or _OVERLONG_UTF8_RE.search(value):
        return True

    variants, excessive_encoding = _iter_decoded_variants(value)
    if excessive_encoding:
        return True

    for candidate in variants:
        if "\x00" in candidate:
            return True
        if _PATH_TRAVERSAL_SEGMENT_RE.search(candidate):
            return True
    return False


def validate_arguments_safety(arguments: dict[str, Any]) -> str | None:
    """Recursively validate untrusted tool arguments for hostile payloads.

    Rejects excessive nesting, unsupported non-JSON runtime types, null bytes,
    control characters in argument keys, and path traversal sequences.
    """
    return _validate_value_recursive(arguments, depth=0, is_root=True)


def _validate_value_recursive(
    value: Any,
    *,
    depth: int,
    is_root: bool = False,
) -> str | None:
    if depth > _MAX_ARG_DEPTH:
        return f"Denied arguments exceeding maximum nesting depth ({_MAX_ARG_DEPTH})."

    if is_root and not isinstance(value, dict):
        return "Denied malformed arguments container (expected mapping)."

    if value is None or isinstance(value, (bool, int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return "Denied non-finite float in tool arguments."
        return None

    if isinstance(value, str):
        if "\x00" in value or "%00" in value:
            return "Denied null-byte payload in tool arguments."
        if contains_path_traversal(value):
            return "Denied path traversal payload in tool arguments."
        return None

    if isinstance(value, list):
        for item in value:
            err = _validate_value_recursive(item, depth=depth + 1)
            if err is not None:
                return err
        return None

    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not key or _CONTROL_CHAR_RE.search(key):
                return "Denied invalid or control-character argument key."
            if contains_path_traversal(key):
                return "Denied path traversal payload in argument key."
            err = _validate_value_recursive(item, depth=depth + 1)
            if err is not None:
                return err
        return None

    return "Denied unsupported non-JSON value type in tool arguments."


def path_within_prefixes(raw_value: Any, normalized_prefixes: Sequence[str]) -> bool:
    """Check whether `raw_value` is a safe absolute POSIX path within allowed prefixes."""
    if not isinstance(raw_value, str) or not raw_value:
        return False
    if _CONTROL_CHAR_RE.search(raw_value) or "\\" in raw_value:
        return False
    if unicodedata.normalize("NFKC", raw_value) != raw_value:
        return False
    if unquote(raw_value) != raw_value:
        return False
    if not raw_value.startswith("/") or contains_path_traversal(raw_value):
        return False

    norm_path = posixpath.normpath(raw_value)
    for prefix in normalized_prefixes:
        if prefix == "/":
            return norm_path.startswith("/")
        if norm_path == prefix or norm_path.startswith(f"{prefix}/"):
            return True
    return False


def _regex_search_strict(pattern: re.Pattern[str], candidate: str, *, raw_pattern: str) -> bool:
    """Match `pattern` against `candidate` with strict `$` end-of-string semantics."""
    if (
        candidate.endswith("\n")
        and not (pattern.flags & re.MULTILINE)
        and pattern.pattern == raw_pattern
    ):
        strict_pattern = _rewrite_strict_dollar_anchors(raw_pattern)
        if strict_pattern != raw_pattern:
            return re.compile(strict_pattern, pattern.flags).search(candidate) is not None
    return pattern.search(candidate) is not None


def matches_regex_condition(
    raw_value: Any,
    pattern: re.Pattern[str],
    *,
    raw_pattern: str,
    permissive: bool,
) -> bool:
    """Evaluate a regex condition with asymmetric zero-trust normalization.

    - For permissive rules (`allow`, `dry_run`), BOTH the exact string and its
      NFKC-normalized form must match, preventing homoglyph smuggling upstream.
    - For restrictive rules (`deny`, `require_approval`), matching ANY decoded or
      NFKC-normalized variant triggers the restriction, defeating encoding bypasses.
    """
    if not isinstance(raw_value, str):
        return False

    if permissive:
        nfkc_value = unicodedata.normalize("NFKC", raw_value)
        return _regex_search_strict(
            pattern, raw_value, raw_pattern=raw_pattern
        ) and _regex_search_strict(pattern, nfkc_value, raw_pattern=raw_pattern)

    variants, excessive_encoding = _iter_decoded_variants(raw_value)
    if excessive_encoding:
        return True
    return any(
        _regex_search_strict(pattern, candidate, raw_pattern=raw_pattern) for candidate in variants
    )


def _parse_int_part(token: str) -> int | None:
    """Parse a single `inet_aton` integer part (hex `0x`, octal `0`, or decimal)."""
    if not token or token.startswith(("+", "-")):
        return None
    if token.startswith(("0x", "0X")):
        if len(token) < 3:
            return None
        try:
            return int(token, 16)
        except ValueError:
            return None
    if token.startswith("0") and len(token) > 1:
        if not all(ch in "01234567" for ch in token):
            return None
        return int(token, 8)
    if token.isdigit():
        return int(token, 10)
    return None


def _looks_like_numeric_ip(host: str) -> bool:
    """Return True if every dot-separated label looks numeric/hex/octal (e.g. `08.0.0.1`)."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return False
    return all(
        bool(part)
        and (
            part.isdigit()
            or (
                part.startswith(("0x", "0X"))
                and len(part) >= 3
                and all(ch in "0123456789abcdefABCDEF" for ch in part[2:])
            )
        )
        for part in parts
    )


def _parse_inet_aton_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse standard and non-standard (`inet_aton`) IPv4 encodings."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None

    parsed_parts: list[int] = []
    for part in parts:
        val = _parse_int_part(part)
        if val is None or val < 0:
            return None
        parsed_parts.append(val)

    count = len(parsed_parts)
    if count == 1:
        total = parsed_parts[0]
        if total > 0xFFFFFFFF:
            return None
        return ipaddress.IPv4Address(total)

    if count == 2:
        a, b = parsed_parts
        if a > 0xFF or b > 0xFFFFFF:
            return None
        return ipaddress.IPv4Address((a << 24) | b)

    if count == 3:
        a, b, c = parsed_parts
        if a > 0xFF or b > 0xFF or c > 0xFFFF:
            return None
        return ipaddress.IPv4Address((a << 24) | (b << 16) | c)

    a, b, c, d = parsed_parts
    if any(octet > 0xFF for octet in (a, b, c, d)):
        return None
    return ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)


def _expand_ipv6_embedded(addr: ipaddress.IPv6Address) -> list[IPAddress]:
    """Return `addr` alongside any embedded IPv4 addresses (mapped, 6to4, Teredo, NAT64)."""
    results: list[IPAddress] = [addr]
    if addr.ipv4_mapped is not None:
        results.append(addr.ipv4_mapped)
    if addr.sixtofour is not None:
        results.append(addr.sixtofour)
    if addr.teredo is not None:
        server_ip, client_ip = addr.teredo
        results.append(server_ip)
        results.append(client_ip)
    if addr in _NAT64_NETWORK:
        results.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    # Deprecated IPv4-compatible IPv6 `::a.b.c.d` (excluding `::` and `::1`).
    addr_int = int(addr)
    if (addr_int >> 32) == 0 and addr_int > 1:
        results.append(ipaddress.IPv4Address(addr_int & 0xFFFFFFFF))
    return results


def _extract_embedded_dns_ipv4s(host: str) -> list[ipaddress.IPv4Address]:
    """Extract dotted or hyphenated IPv4 addresses embedded in DNS rebinding hostnames."""
    extracted: list[ipaddress.IPv4Address] = []
    labels = [lbl for lbl in host.split(".") if lbl]

    # Check 4 consecutive numeric labels, e.g. `169.254.169.254.attacker.com`.
    for idx in range(len(labels) - 3):
        candidate = ".".join(labels[idx : idx + 4])
        parsed = _parse_inet_aton_ipv4(candidate)
        if parsed is not None:
            extracted.append(parsed)

    # Check hyphen-separated 4-octet labels, e.g. `169-254-169-254.attacker.com`.
    for label in labels:
        hyphen_tokens = label.split("-")
        for idx in range(len(hyphen_tokens) - 3):
            octets = hyphen_tokens[idx : idx + 4]
            if all(tok.isdigit() for tok in octets):
                parsed = _parse_inet_aton_ipv4(".".join(octets))
                if parsed is not None:
                    extracted.append(parsed)

    return extracted


def _extract_host_from_netloc(scheme: str, raw_netloc: str) -> str | None:
    """Decode, validate, and extract `hostname` from a URL authority/netloc."""
    if not raw_netloc or "@" in raw_netloc:
        return None

    variants, excessive_encoding = _iter_decoded_variants(raw_netloc)
    if excessive_encoding:
        return None

    decoded_netloc = variants[-1]
    if not decoded_netloc or _CONTROL_CHAR_RE.search(decoded_netloc):
        return None
    if any(ch.isspace() or ch in ("/", "\\", "?", "#", "@") for ch in decoded_netloc):
        return None

    # Allow bare unbracketed IPv6 literals when passed directly as an IP argument.
    if ":" in decoded_netloc and not decoded_netloc.startswith("["):
        ip_part = decoded_netloc.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(ip_part)
            return decoded_netloc.lower()
        except ValueError:
            pass

    try:
        parsed = urlsplit(f"{scheme}://{decoded_netloc}")
        _ = parsed.port
    except ValueError:
        return None

    host = parsed.hostname
    if not host:
        return None
    if host.endswith("."):
        host = host[:-1]
    return host.lower() if host else None


def _extract_host_from_target(raw_target: str) -> str | None:
    """Extract and normalize the host portion of a URL or bare host/IP string.

    Returns `None` when the target is malformed, uses a disallowed scheme,
    contains userinfo `@` or backslashes, or smuggles delimiters in authority.
    """
    if not raw_target or any(ch.isspace() for ch in raw_target):
        return None
    if _CONTROL_CHAR_RE.search(raw_target) or "\\" in raw_target:
        return None

    nfkc_target = unicodedata.normalize("NFKC", raw_target)
    if (
        _CONTROL_CHAR_RE.search(nfkc_target)
        or "\\" in nfkc_target
        or any(ch.isspace() for ch in nfkc_target)
    ):
        return None

    if "://" in nfkc_target:
        try:
            raw_split = urlsplit(raw_target)
            nfkc_split = urlsplit(nfkc_target)
        except ValueError:
            return None

        scheme = nfkc_split.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        if not raw_split.netloc or not nfkc_split.netloc:
            return None

        raw_host = _extract_host_from_netloc(scheme, raw_split.netloc)
        nfkc_host = _extract_host_from_netloc(scheme, nfkc_split.netloc)
        if raw_host is None or nfkc_host is None or raw_host != nfkc_host:
            return None
        return nfkc_host

    return _extract_host_from_netloc("http", nfkc_target)


def _resolve_target_ips(host: str) -> tuple[list[IPAddress], bool]:
    """Parse `host` into candidate IP addresses.

    Returns `(addresses, force_block)` where `force_block` is True if `host` is a
    known DNS-rebinding/metadata hostname or a malformed IP literal.
    """
    # Strip IPv6 scope/zone identifier (e.g. `fe80::1%eth0`).
    ip_candidate = host.split("%", 1)[0] if ":" in host else host

    # 1. Try IPv6 literal.
    if ":" in ip_candidate:
        try:
            ipv6_addr = ipaddress.IPv6Address(ip_candidate)
        except ValueError:
            return [], True
        return _expand_ipv6_embedded(ipv6_addr), False

    # 2. Canonicalize via IDNA (converting Unicode label separators like '。' to '.')
    #    and strip any trailing DNS root dot before applying hostname or IP checks.
    try:
        canonical_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return [], True
    if canonical_host.endswith("."):
        canonical_host = canonical_host[:-1]
    if not canonical_host:
        return [], True

    # 3. Check known DNS-rebinding / metadata / loopback hostnames.
    if canonical_host == "localhost" or canonical_host.endswith(".localhost"):
        return [ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1")], False
    if canonical_host in _BLOCKED_REBINDING_HOSTS or canonical_host.endswith(
        _BLOCKED_REBINDING_SUFFIXES
    ):
        return [], True

    # 4. Try standard or `inet_aton` IPv4 literal (decimal, octal, hex, shortened).
    ipv4_addr = _parse_inet_aton_ipv4(canonical_host)
    if ipv4_addr is not None:
        return [ipv4_addr], False

    # If every dot-separated token looked numeric (e.g. invalid octal `08.0.0.1` or `999.1.1.1`),
    # fail closed rather than treating it as a hostname.
    if _looks_like_numeric_ip(canonical_host):
        return [], True

    # 5. Validate standard DNS hostname syntax and scan for embedded IPv4 octets.
    if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-." for ch in canonical_host):
        return [], True
    if (
        canonical_host.startswith("-")
        or canonical_host.endswith("-")
        or "." not in canonical_host
        or canonical_host.rsplit(".", 1)[-1].isdigit()
    ):
        return [], True

    embedded = _extract_embedded_dns_ipv4s(canonical_host)
    return list(embedded), False


def is_blocked_by_cidrs(raw_value: Any, networks: Sequence[IPNetwork]) -> bool:
    """Return True if `raw_value` is malformed, an SSRF/rebinding target, or in `networks`."""
    if not isinstance(raw_value, str):
        return True

    host = _extract_host_from_target(raw_value)
    if host is None:
        return True

    addresses, force_block = _resolve_target_ips(host)
    if force_block:
        return True

    blocks_loopback = any(
        (isinstance(net, ipaddress.IPv4Network) and net.overlaps(_IPV4_LOOPBACK_NET))
        or (isinstance(net, ipaddress.IPv6Network) and net.overlaps(_IPV6_LOOPBACK_NET))
        for net in networks
    )
    blocks_link_local = any(
        (isinstance(net, ipaddress.IPv4Network) and net.overlaps(_IPV4_LINK_LOCAL_NET))
        or (isinstance(net, ipaddress.IPv6Network) and net.overlaps(_IPV6_LINK_LOCAL_NET))
        for net in networks
    )

    for addr in addresses:
        for net in networks:
            if addr.version == net.version and addr in net:
                return True
        if blocks_loopback and (addr.is_loopback or addr.is_unspecified):
            return True
        is_aws_imds_v6 = isinstance(addr, ipaddress.IPv6Address) and addr in _AWS_IMDS_IPV6
        if blocks_link_local and (addr.is_link_local or is_aws_imds_v6):
            return True

    return False
