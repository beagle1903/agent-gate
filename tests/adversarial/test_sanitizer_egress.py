"""Adversarial security tests for the AgentGate output sanitizer."""

from __future__ import annotations

import json
import time

from agentgate.sanitizer import (
    SAFE_ERROR_MESSAGE,
    SAFE_FALLBACK_MESSAGE,
    DefaultOutputSanitizer,
)


def _aws_key() -> str:
    return "".join(["AKIA", "IOSFODNN7EXAMPLE"])


def _gh_token() -> str:
    return "_".join(["ghp", "1234567890abcdef1234567890abcdef1234"])


def test_secret_straddling_scan_window_boundary_never_leaks_fragment() -> None:
    """A secret straddling max_scan_bytes must be dropped/redacted, never leaked partially."""
    gh = _gh_token()
    sanitizer = DefaultOutputSanitizer(
        max_output_bytes=256,
        max_scan_bytes=512,
        truncation_notice="\n[TRUNCATED]",
    )

    # Place the secret right across byte 512 so half is inside scan window and half outside.
    prefix = "A" * 500 + " "
    payload = prefix + gh + " trailing"
    result = sanitizer.sanitize(payload)

    assert gh not in result
    assert gh[:10] not in result
    assert len(result.encode("utf-8")) <= 256
    assert result.endswith("\n[TRUNCATED]")


def test_secret_straddling_output_byte_boundary_never_leaks() -> None:
    """A secret straddling max_output_bytes is redacted before truncation."""
    aws = _aws_key()
    sanitizer = DefaultOutputSanitizer(
        max_output_bytes=160,
        max_scan_bytes=1024,
        truncation_notice="\n[TRUNCATED]",
    )

    # Truncation budget is ~148 bytes; place secret right across byte 145.
    payload = ("x" * 140) + " " + aws + " " + ("y" * 100)
    result = sanitizer.sanitize(payload)

    assert aws not in result
    assert aws[:6] not in result
    assert len(result.encode("utf-8")) <= 160
    assert result.endswith("\n[TRUNCATED]")
    # No broken half-[REDACTED: tag at the end before notice.
    body = result.removesuffix("\n[TRUNCATED]")
    assert not body.endswith("[REDACTED:")


def test_unclosed_pem_private_key_block_is_fully_redacted() -> None:
    """A truncated/unclosed PEM private key without END marker must still be scrubbed."""
    body_line = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    unclosed_pem = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + body_line + "\nabcdef12345"

    sanitizer = DefaultOutputSanitizer()
    result = sanitizer.sanitize(f"debug dump:\n{unclosed_pem}")

    assert body_line not in result
    assert "abcdef12345" not in result
    assert "[REDACTED:pem_private_key]" in result


def test_json_unicode_escaped_secret_is_decoded_and_redacted() -> None:
    """Secrets obfuscated via JSON \\uXXXX escapes must still be caught."""
    # \u0041 == 'A' -> forms synthetic AKIA... access key once parsed as JSON.
    obfuscated_json = '{"message": "key is \\u0041KIAIOSFODNN7EXAMPLE"}'
    sanitizer = DefaultOutputSanitizer()

    result = sanitizer.sanitize(obfuscated_json)
    assert _aws_key() not in result
    assert "KIAIOSFODNN7EXAMPLE" not in result
    assert "[REDACTED:aws_access_key]" in result


def test_oversized_json_string_fails_closed_without_exposing_undecoded_prefix() -> None:
    """Oversized JSON exceeding max_scan_bytes must fail closed rather than expose raw escapes."""
    gh = _gh_token()
    sanitizer = DefaultOutputSanitizer(
        max_output_bytes=256,
        max_scan_bytes=512,
        truncation_notice="\n[TRUNCATED]",
    )
    huge_json = json.dumps({"leak": gh, "pad": "z" * 2000})
    result = sanitizer.sanitize(huge_json)

    assert gh not in result
    assert result == SAFE_FALLBACK_MESSAGE
    assert len(result.encode("utf-8")) <= 256

    # Unicode-escaped sensitive key in oversized JSON must never leak its value.
    escaped_key_json = '{"\\u0070assword":"hunter2","pad":"' + ("z" * 2000) + '"}'
    escaped_result = sanitizer.sanitize(escaped_key_json)
    assert "hunter2" not in escaped_result
    assert "\\u0070assword" not in escaped_result
    assert escaped_result == SAFE_FALLBACK_MESSAGE


def test_escaped_quotes_in_embedded_json_and_dict_repr_do_not_leak_suffix() -> None:
    """Escaped quotes inside quoted assignment values must not truncate redaction early."""
    sanitizer = DefaultOutputSanitizer()
    suffix = "_".join(["sensitive", "suffix", "999"])

    embedded_json = f'log: {{"password": "prefix\\"{suffix}", "safe": "visible"}}'
    out_json = sanitizer.sanitize(embedded_json)
    assert suffix not in out_json
    assert "prefix" not in out_json
    assert '"safe": "visible"' in out_json
    assert "[REDACTED:generic_secret]" in out_json

    embedded_dict = f"err: {{'api_key': 'prefix\\'{suffix}', 'ok': True}}"
    out_dict = sanitizer.sanitize(embedded_dict)
    assert suffix not in out_dict
    assert "prefix" not in out_dict
    assert "'ok': True" in out_dict
    assert "[REDACTED:generic_secret]" in out_dict

    unclosed_quote = f'log: password="prefix\\"{suffix}'
    out_unclosed = sanitizer.sanitize(unclosed_quote)
    assert suffix not in out_unclosed
    assert "prefix" not in out_unclosed
    assert "[REDACTED:generic_secret]" in out_unclosed


def test_hostile_exception_raising_in_str_fails_closed() -> None:
    """A custom exception whose __str__ raises must fail closed to SAFE_ERROR_MESSAGE."""

    class HostileError(Exception):
        def __str__(self) -> str:
            raise RuntimeError("boom inside __str__")

    sanitizer = DefaultOutputSanitizer()
    assert sanitizer.sanitize_error(HostileError()) == SAFE_ERROR_MESSAGE


def test_error_with_nested_repr_and_ansi_injection_scrubbed() -> None:
    """Secrets inside Python dict reprs and ANSI sequences in exceptions are scrubbed."""
    gh = _gh_token()
    synthetic_val = "_".join(["s3cr3t", "db", "pass", "value"])
    err = ValueError(
        f"\x1b[2J\x1b[31mRequest failed: {{'api_key': '{synthetic_val}', 'gh': '{gh}'}}\r\n"
        f"Authorization: Basic dTpw"
    )
    sanitizer = DefaultOutputSanitizer()
    result = sanitizer.sanitize_error(err)

    assert synthetic_val not in result
    assert gh not in result
    assert "dTpw" not in result
    assert "\x1b" not in result
    assert "\r" not in result
    assert "\n" not in result
    assert "[REDACTED:generic_secret]" in result
    assert "[REDACTED:github_token]" in result
    assert "[REDACTED:basic_auth]" in result


def test_redos_resistance_on_adversarial_inputs() -> None:
    """Crafted repetitive patterns must complete quickly without catastrophic backtracking."""
    sanitizer = DefaultOutputSanitizer(max_output_bytes=65_536)

    adversarial_inputs = [
        "-----BEGIN " + ("A" * 50_000),
        "password" + (" " * 50_000) + "=abc",
        'password="' + ("a" * 50_000),
        "https://" + ("a" * 50_000),
        "Bearer " + ("a" * 50_000) + "!",
        "eyJ" + ("a" * 50_000),
        ("a_b_c_" * 10_000),
        # Oversized token + whitespace exercises linear-time strip_trailing_partial_token.
        ("a" * 262_143) + " tail",
    ]

    start = time.monotonic()
    for payload in adversarial_inputs:
        out = sanitizer.sanitize(payload)
        assert len(out.encode("utf-8")) <= 65_536
    elapsed = time.monotonic() - start
    assert elapsed < 2.0, f"Sanitizer took too long on adversarial inputs: {elapsed:.2f}s"


def test_deeply_nested_json_payload_fails_safely() -> None:
    """Deeply nested JSON beyond Python/config depth never crashes or leaks raw content."""
    sanitizer = DefaultOutputSanitizer(max_json_depth=8)
    deep_str = ("[" * 2000) + f'"{_aws_key()}"' + ("]" * 2000)
    out = sanitizer.sanitize(deep_str)

    # Either depth-capped, text-redacted, or safe fallback — never raw AWS key!
    assert _aws_key() not in out
    assert (
        out == SAFE_FALLBACK_MESSAGE
        or "[REDACTED:aws_access_key]" in out
        or "[REDACTED:max_depth_exceeded]" in out
    )
