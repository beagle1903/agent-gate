"""Unit tests for SSRF/CIDR normalization and path-traversal validators."""

from __future__ import annotations

import pytest

from agentgate.policy.validators import (
    _resolve_target_ips,
    contains_path_traversal,
    is_blocked_by_cidrs,
    matches_regex_condition,
    parse_cidr_network,
    validate_arguments_safety,
    validate_tool_name,
)

_STANDARD_NETWORKS = tuple(
    parse_cidr_network(c)
    for c in ("169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16")
)


@pytest.mark.parametrize(
    "blocked_target",
    [
        # Direct IPv4 metadata, loopback, private
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/admin",
        "http://10.0.0.42/internal",
        "http://192.168.1.10/router",
        "http://0.0.0.0:8000/",
        # Bare host/IP targets (without http://)
        "169.254.169.254",
        "10.0.0.5:8080",
        "[::1]:8080",
        "::1",
        "fe80::1%eth0",
        # Octal, hex, decimal integer, and shortened inet_aton IPv4 forms
        "http://0x7f000001/",
        "http://0x7f.0x0.0x0.0x1/",
        "http://0177.0.0.1/",
        "http://017700000001/",
        "http://2130706433/",
        "http://127.1/",
        "http://127.0.1/",
        "http://2852039166/",
        "http://0xa9fea9fe/",
        "http://0251.0376.0251.0376/",
        "http://169.16689662/",
        # IPv6 loopback, link-local, unspecified, AWS IMDSv6, and embedded IPv4 transitions
        "http://[::1]/",
        "http://[::]/",
        "http://[0:0:0:0:0:0:0:1]:9000/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::127.0.0.1]/",
        "http://[2002:a9fe:a9fe::1]/",
        "http://[2001:0000:a9fe:a9fe:0000:0000:f501:5601]/",
        "http://[64:ff9b::169.254.169.254]/",
        "http://[fe80::1]/",
        "http://[fe80::1%25eth0]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        # URL-encoded, double-encoded, and Unicode NFKC IP evasions
        "http://%31%36%39.%32%35%34.%31%36%39.%32%35%34/",
        "http://%2531%2532%2537.0.0.1/",
        "http://１６９.２５４.１６９.２５４/",
        # Loopback aliases, metadata domains, IDNA dot separators, and DNS rebinding hosts
        "http://localhost/admin",
        "http://localhost./admin",
        "http://localhost。/admin",
        "http://api.localhost:3000/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google。internal/computeMetadata/v1/",
        "http://169。254。169。254/latest/meta-data/",
        "http://127｡0｡0｡1/",
        "http://。/",
        "http://instance-data.ec2.internal/",
        "http://169.254.169.254.nip.io/",
        "http://127.0.0.1.sslip.io/",
        "http://7f000001.c0a80001.rbndr.us/",
        "http://169.254.169.254.attacker.example/",
        "http://ip-169-254-169-254.attacker.example/",
        # Malformed URLs, parser differentials, disallowed schemes, and non-strings
        None,
        12345,
        "",
        "   ",
        "http://",
        "http:///path-only",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://93.184.216.34/pub",
        "https://example.com@169.254.169.254/",
        "https://example.com%2f@169.254.169.254/",
        "https://169.254.169.254%23.example.com/",
        "https://example.com\\@169.254.169.254/",
        "http://example.com:99999/",
        "http://[::1/",
        "http://[not-an-ipv6]/",
        "http://[not:an:ipv6]/",
        "http://:8080/",
        "http://08.0.0.1/",
        "http://999.1.1.1/",
        "http://99999999999/",
        "http://0x/",
        "http://0xzz.0.0.1/",
        "http://redis:6379/",
        "http://+127.0.0.1/",
        "http://127.99999999/",
        "http://127.0.99999/",
        "http://127.300.0.1/",
        "http://-badhost.com/",
        "http://bad..host.com/",
        "http://bad$host.com/",
        "http://\ud800.com/",
        "http://example.com\x00/",
        "http://example.com%0a/",
        "http://example.com\uff3c@169.254.169.254/",
        "http://http：//example.com/",
        "example.com:99999",
        "example.com:notaport",
        ".",
    ],
)
def test_ssrf_and_malformed_targets_are_blocked(blocked_target: object) -> None:
    assert is_blocked_by_cidrs(blocked_target, _STANDARD_NETWORKS) is True


def test_excessive_percent_encoding_in_netloc_is_blocked() -> None:
    host = "example.com"
    for _ in range(6):
        host = "".join(f"%{ord(ch):02x}" for ch in host)
    assert is_blocked_by_cidrs(f"https://{host}/", _STANDARD_NETWORKS) is True


@pytest.mark.parametrize(
    "safe_target",
    [
        "https://example.com",
        "https://api.github.com/repos/beagle1903/agent-gate?page=1&q=hello%20world",
        "https://example.com.:443/health",
        "https://93.184.216.34/index.html",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "93.184.216.34:443",
        "[2606:2800:220:1:248:1893:25c8:1946]:443",
        "2606:2800:220:1:248:1893:25c8:1946",
        "api.example.com",
    ],
)
def test_public_clean_targets_are_not_blocked(safe_target: str) -> None:
    assert is_blocked_by_cidrs(safe_target, _STANDARD_NETWORKS) is False


def test_explicit_ipv6_cidr_matching() -> None:
    v6_nets = (parse_cidr_network("2001:db8::/32"),)
    assert is_blocked_by_cidrs("https://[2001:db8::1]/", v6_nets) is True
    assert is_blocked_by_cidrs("https://[2606:4700:4700::1111]/", v6_nets) is False


@pytest.mark.parametrize(
    "traversal_payload",
    [
        "..",
        "../etc/passwd",
        "..\\windows\\system32\\config\\sam",
        "/var/www/../../etc/shadow",
        "subdir/..",
        "%2e%2e%2fetc%2fpasswd",
        "%252e%252e%252fsecret",
        "..%2fsecret",
        "..%5csecret",
        "．．／secret",
        "..%c0%afetc/passwd",
        "..%c1%9cwindows/win.ini",
        "..%e0%80%afetc/passwd",
        "safe\x00../etc/passwd",
    ],
)
def test_path_traversal_variants_detected(traversal_payload: str) -> None:
    assert contains_path_traversal(traversal_payload) is True


def test_excessive_encoding_triggers_traversal_detector() -> None:
    encoded = "normal_path"
    for _ in range(6):
        encoded = "".join(f"%{ord(ch):02x}" for ch in encoded)
    assert contains_path_traversal(encoded) is True


def test_encoded_null_byte_triggers_traversal_detector() -> None:
    assert contains_path_traversal("report%2500.pdf") is True


@pytest.mark.parametrize(
    "benign_text",
    [
        "/workspace/project/README.md",
        "Loading...",
        "v1.0..v2.0",
        "file..name.txt",
        "normal-value_123",
    ],
)
def test_benign_strings_do_not_trigger_path_traversal(benign_text: str) -> None:
    assert contains_path_traversal(benign_text) is False


def test_direct_validator_edge_cases() -> None:
    assert validate_tool_name("") is not None
    assert validate_tool_name("valid_tool.v1:read-item") is None

    bad_root: object = ["not", "a", "dict"]
    assert validate_arguments_safety(bad_root) is not None  # type: ignore[arg-type]
    assert _resolve_target_ips("not:an:ipv6") == ([], True)
    assert _resolve_target_ips("") == ([], True)

    import re

    pat = re.compile(r"prod")
    assert matches_regex_condition(None, pat, raw_pattern="prod", permissive=True) is False
    # Unanchored regex (without trailing '$') allows trailing newline when matching substring
    assert matches_regex_condition("prod\n", pat, raw_pattern="prod", permissive=True) is True
    # Anchored regex with trailing '$' matches exact 'prod' (without trailing newline)
    anchored = re.compile(r"^prod$")
    assert matches_regex_condition("prod", anchored, raw_pattern="^prod$", permissive=True) is True
    # Grouped and alternated '$' anchors also reject trailing newlines
    grouped = re.compile(r"^(dev$)")
    assert matches_regex_condition("dev", grouped, raw_pattern="^(dev$)", permissive=True) is True
    assert (
        matches_regex_condition("dev\n", grouped, raw_pattern="^(dev$)", permissive=True) is False
    )
    alternated = re.compile(r"^(?:dev$|staging$)")
    assert (
        matches_regex_condition(
            "staging\n", alternated, raw_pattern="^(?:dev$|staging$)", permissive=True
        )
        is False
    )
    # Character classes with literal '$' and escaped '\$' are preserved while end '$' is strict
    char_class = re.compile(r"^[$a-z]+$")
    assert (
        matches_regex_condition("$dev", char_class, raw_pattern="^[$a-z]+$", permissive=True)
        is True
    )
    assert (
        matches_regex_condition("$dev\n", char_class, raw_pattern="^[$a-z]+$", permissive=True)
        is False
    )
    leading_bracket_class = re.compile(r"^[]$]+$")
    assert (
        matches_regex_condition("]$", leading_bracket_class, raw_pattern="^[]$]+$", permissive=True)
        is True
    )
    assert (
        matches_regex_condition(
            "]$\n", leading_bracket_class, raw_pattern="^[]$]+$", permissive=True
        )
        is False
    )
    escaped_dollar = re.compile(r"^price\$100$")
    assert (
        matches_regex_condition(
            "price$100", escaped_dollar, raw_pattern=r"^price\$100$", permissive=True
        )
        is True
    )
    assert (
        matches_regex_condition(
            "price$100\n", escaped_dollar, raw_pattern=r"^price\$100$", permissive=True
        )
        is False
    )
    # Explicit inline MULTILINE (?m) preserves multiline semantics
    from agentgate.policy.validators import compile_arg_regex

    multiline_pat = compile_arg_regex(r"(?m)^dev$")
    assert (
        matches_regex_condition(
            "dev\nother", multiline_pat, raw_pattern=r"(?m)^dev$", permissive=True
        )
        is True
    )
    over_encoded = "prod"
    for _ in range(6):
        over_encoded = "".join(f"%{ord(ch):02x}" for ch in over_encoded)
    assert (
        matches_regex_condition(over_encoded, anchored, raw_pattern="^prod$", permissive=False)
        is True
    )
