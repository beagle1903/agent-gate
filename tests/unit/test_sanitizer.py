"""Unit tests for the AgentGate output sanitizer (secret redaction & payload bounds)."""

from __future__ import annotations

import json
import re
from typing import Any

import pytest
from pydantic import ValidationError

from agentgate.sanitizer import (
    DEFAULT_MAX_ERROR_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    SAFE_ERROR_MESSAGE,
    SAFE_FALLBACK_MESSAGE,
    DefaultOutputSanitizer,
    OutputSanitizer,
    SanitizerConfig,
    SecretPattern,
    is_sensitive_key,
    redaction_tag,
    sanitize_error_message,
    shannon_entropy,
)
from agentgate.sanitizer.patterns import (
    _looks_like_path_token,
    classify_standalone_secret,
    looks_high_entropy,
    strip_trailing_partial_token,
)
from agentgate.sanitizer.sanitizer import _decode_utf8_prefix, _looks_like_json_container


def _synthetic_secrets() -> dict[str, str]:
    """Assemble synthetic credentials dynamically so no raw token literals sit in source."""
    return {
        "aws_access_key": "".join(["AKIA", "IOSFODNN7EXAMPLE"]),
        "aws_secret_key": "".join(["wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCYzEXAMPLEKY"]),
        "github_pat_classic": "_".join(["ghp", "1234567890abcdef1234567890abcdef1234"]),
        "github_pat_fine": "_".join(["github", "pat", "11AAAAAA0123456789", "abcdefghijklmnop"]),
        "slack_token": "-".join(["xoxb", "123456789012", "123456789012", "abcdefghijklmnopqrstuv"]),
        "google_api_key": "".join(["AIza", "SyDummyKeyForTestingOnly1234567890"]),
        "stripe_key": "_".join(["sk", "live", "syntheticTestKey0123456789"]),
        "openai_key": "-".join(["sk", "proj", "syntheticOpenAiStyleKey0123456789"]),
        "jwt": ".".join(
            [
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ]
        ),
        "pem_private_key": "\n".join(
            [
                "-----BEGIN " + "RSA PRIVATE KEY-----",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
                "SyntheticKeyMaterialLineTwo0123456789abcdef",
                "-----END " + "RSA PRIVATE KEY-----",
            ]
        ),
        "bearer": "_".join(["tok", "synthetic", "bearer", "value", "987654"]),
        "basic_b64": "dXNlcjpzZWNyZXRwYXNz",
        "high_entropy_b64": "a9Xk2Lm9PqR4sT8vW1yZ3bC5dE7fG0hJ2kL4mN6pQ==",
        "high_entropy_hex": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    }


def test_protocol_conformance_and_defaults() -> None:
    sanitizer: OutputSanitizer = DefaultOutputSanitizer()
    assert sanitizer.sanitize("hello world") == "hello world"
    assert isinstance(sanitizer, DefaultOutputSanitizer)
    assert sanitizer.config.max_output_bytes == DEFAULT_MAX_OUTPUT_BYTES
    assert sanitizer.config.max_error_bytes == DEFAULT_MAX_ERROR_BYTES


def test_config_validation_and_keyword_overrides() -> None:
    cfg = SanitizerConfig(max_output_bytes=512, max_error_bytes=256, max_scan_bytes=1024)
    assert cfg.effective_scan_bytes == 1024

    sanitizer = DefaultOutputSanitizer(
        config=cfg,
        max_output_bytes=1024,
        max_error_bytes=512,
        max_scan_bytes=2048,
        max_json_depth=12,
        entropy_enabled=False,
        entropy_threshold=4.2,
        hex_entropy_threshold=3.2,
        min_entropy_token_length=24,
        truncation_notice="[CUT]",
    )
    assert sanitizer.config.max_output_bytes == 1024
    assert sanitizer.config.max_error_bytes == 512
    assert sanitizer.config.max_scan_bytes == 2048
    assert sanitizer.config.max_json_depth == 12
    assert sanitizer.config.entropy_enabled is False
    assert sanitizer.config.entropy_threshold == 4.2
    assert sanitizer.config.hex_entropy_threshold == 3.2
    assert sanitizer.config.min_entropy_token_length == 24
    assert sanitizer.config.truncation_notice == "[CUT]"

    with pytest.raises(ValidationError, match="max_output_bytes"):
        SanitizerConfig(max_output_bytes=128, truncation_notice="x" * 128)

    with pytest.raises(ValidationError, match="max_error_bytes"):
        SanitizerConfig(max_output_bytes=512, max_error_bytes=128, truncation_notice="x" * 128)

    with pytest.raises(ValidationError, match="max_scan_bytes"):
        SanitizerConfig(max_output_bytes=1024, max_scan_bytes=512)

    with pytest.raises(ValidationError):
        SanitizerConfig(unknown_field=True)  # type: ignore[call-arg]


def test_regex_redaction_for_all_credential_formats() -> None:
    secrets = _synthetic_secrets()
    sanitizer = DefaultOutputSanitizer()

    text = "\n".join(
        [
            f"aws_id={secrets['aws_access_key']}",
            f"AWS_SECRET_ACCESS_KEY={secrets['aws_secret_key']}",
            f"gh1={secrets['github_pat_classic']}",
            f"gh2={secrets['github_pat_fine']}",
            f"slack={secrets['slack_token']}",
            f"google={secrets['google_api_key']}",
            f"stripe={secrets['stripe_key']}",
            f"openai={secrets['openai_key']}",
            f"jwt={secrets['jwt']}",
            f"Authorization: Bearer {secrets['bearer']}",
            f"Authorization: Basic {secrets['basic_b64']}",
            f"Standalone Bearer {secrets['bearer']}",
            f"Standalone Basic {secrets['basic_b64']}",
            "url=https://admin:SuperSecretPass99@db.internal:5432/prod",
            'password="my quoted secret"',
            "api_key='single quoted key'",
            "token=unquoted_token_val&next=visible",
            secrets["pem_private_key"],
            "safe_line=visible-metadata",
        ]
    )

    result = sanitizer.sanitize(text)

    for name, value in secrets.items():
        if name in {"high_entropy_b64", "high_entropy_hex"}:
            continue
        assert value not in result, f"Secret {name} leaked!"

    assert "SuperSecretPass99" not in result
    assert "my quoted secret" not in result
    assert "single quoted key" not in result
    assert "unquoted_token_val" not in result
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" not in result

    assert "[REDACTED:aws_access_key]" in result
    assert "[REDACTED:aws_secret_key]" in result
    assert "[REDACTED:github_token]" in result
    assert "[REDACTED:slack_token]" in result
    assert "[REDACTED:google_api_key]" in result
    assert "[REDACTED:stripe_key]" in result
    assert "[REDACTED:openai_key]" in result
    assert "[REDACTED:jwt]" in result
    assert "[REDACTED:bearer_token]" in result
    assert "[REDACTED:basic_auth]" in result
    assert "[REDACTED:url_credentials]" in result
    assert "[REDACTED:generic_secret]" in result
    assert "[REDACTED:pem_private_key]" in result
    assert "safe_line=visible-metadata" in result
    assert "&next=visible" in result

    # Sanitization must be deterministic and idempotent.
    assert sanitizer.sanitize(result) == result


def test_authorization_header_with_jwt_and_short_basic() -> None:
    secrets = _synthetic_secrets()
    sanitizer = DefaultOutputSanitizer()

    jwt_header = f"Authorization: Bearer {secrets['jwt']}"
    redacted_jwt = sanitizer.sanitize(jwt_header)
    assert redacted_jwt == "Authorization: Bearer [REDACTED:jwt]"
    assert sanitizer.sanitize(redacted_jwt) == redacted_jwt

    short_basic = "Authorization: Basic dTpw"
    redacted_basic = sanitizer.sanitize(short_basic)
    assert redacted_basic == "Authorization: Basic [REDACTED:basic_auth]"
    assert "dTpw" not in redacted_basic

    custom_auth = "Authorization: CustomRawSecretValue"
    assert sanitizer.sanitize(custom_auth) == "Authorization: [REDACTED:generic_secret]"


def test_standalone_basic_auth_avoids_prose_false_positives() -> None:
    sanitizer = DefaultOutputSanitizer()
    prose = (
        "This is a Basic example of Basic Authentication and Basic configuration. "
        "Also Basic ALLCAPS is not base64, and Basic [REDACTED:basic_auth] stays intact."
    )
    assert sanitizer.sanitize(prose) == prose


def test_entropy_detection_and_false_positive_heuristics() -> None:
    secrets = _synthetic_secrets()
    sanitizer = DefaultOutputSanitizer()

    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == pytest.approx(2.0)

    # High-entropy base64 and hex secrets are redacted.
    b64_out = sanitizer.sanitize(f"blob={secrets['high_entropy_b64']}")
    assert secrets["high_entropy_b64"] not in b64_out
    assert b64_out == "blob=[REDACTED:high_entropy]"

    hex_out = sanitizer.sanitize(f"digest={secrets['high_entropy_hex']}")
    assert secrets["high_entropy_hex"] not in hex_out
    assert hex_out == "digest=[REDACTED:high_entropy]"

    # Purely alphabetic random mixed-case string of sufficient length and entropy.
    random_alpha = "aBcDeFgHiJkLmNoPqRsTuVwXyZaBcDeFgHiJkL"
    assert looks_high_entropy(random_alpha) is True

    # Low-entropy hex (only digits or only alpha or repeated) is not flagged.
    assert looks_high_entropy("0" * 32) is False
    assert looks_high_entropy("a" * 32) is False
    assert looks_high_entropy("a1" * 16) is False
    assert looks_high_entropy("short") is False
    assert looks_high_entropy("onlylowercaseletterswithoutmixedcase") is False
    assert looks_high_entropy("a1b2c3d4e5f6g7h8i9j0") is False  # 2 classes, len 20 < 32
    assert looks_high_entropy("AAaaBBbbCCccDDddEEeeFFffGGggHHhh") is False  # low entropy alpha

    # Benign prose, UUIDs, identifiers, slugs, and paths are preserved.
    benign_samples = [
        "550e8400-e29b-41d4-a716-446655440000",
        "UserAuthenticationServiceProvider",
        "kubernetes_deployment_rollout_status_v2",
        "PRODUCTION_CLUSTER_REGION_US_EAST_1",
        "internationalization",
        "/var/log/agentgate/production/service-2026-12-29",
        "https://docs.example.com/api/v2/projects/my-service/deployments",
        "The quick brown fox jumps over the lazy dog.",
    ]
    for sample in benign_samples:
        assert sanitizer.sanitize(sample) == sample

    # Secret embedded in a URL path segment is STILL caught while preserving benign segments.
    url_with_secret = f"https://api.example.com/files/{secrets['high_entropy_b64']}/download"
    redacted_url = sanitizer.sanitize(url_with_secret)
    assert secrets["high_entropy_b64"] not in redacted_url
    assert redacted_url == "https://api.example.com/files/[REDACTED:high_entropy]/download"

    # Path token helper edge cases.
    assert _looks_like_path_token("no_slash_here", "") is False
    assert _looks_like_path_token("trailing_slash/", "") is True

    # Disabling entropy leaves non-regex random tokens untouched.
    no_entropy = DefaultOutputSanitizer(entropy_enabled=False)
    assert no_entropy.sanitize(secrets["high_entropy_b64"]) == secrets["high_entropy_b64"]


def test_sensitive_key_classification() -> None:
    assert is_sensitive_key("") is False
    assert is_sensitive_key("___") is False

    for sensitive in (
        "password",
        "userPassword",
        "db_passwd",
        "aws_secret_access_key",
        "apiKey",
        "x-api-key",
        "private_key",
        "client_secret",
        "access_token",
        "authorization",
        "authHeader",
        "credentials",
        "set-cookie",
        "hmac_signature",
        "connection_string",
        "dsn",
        "secret_token_count",
    ):
        assert is_sensitive_key(sensitive) is True, f"Expected sensitive: {sensitive}"

    for benign in (
        "author",
        "authority",
        "compass",
        "bypass_cache",
        "max_tokens",
        "token_count",
        "prompt_token_limit",
        "public_key",
        "primary_key",
        "username",
        "status",
    ):
        assert is_sensitive_key(benign) is False, f"Expected benign: {benign}"


def test_custom_extra_patterns_and_standalone_classification() -> None:
    custom = SecretPattern(
        name="custom_corp_key",
        pattern=re.compile(r"\bCORP-[0-9A-F]{16}\b"),
    )
    prefix_rule = SecretPattern(
        name="custom_header",
        pattern=re.compile(r"(X-Corp-Key:\s*)()(\S+)()"),
        preserve_prefix=True,
    )
    sanitizer = DefaultOutputSanitizer(extra_patterns=(custom, prefix_rule))

    sample_corp = "CORP-0123456789ABCDEF"
    assert sanitizer.sanitize(f"found {sample_corp}") == "found [REDACTED:custom_corp_key]"
    assert sanitizer.sanitize("X-Corp-Key: SecretVal123") == "X-Corp-Key: [REDACTED:custom_header]"
    # Already redacted preserves idempotency on preserve_prefix SecretPattern.
    assert (
        sanitizer.sanitize("X-Corp-Key: [REDACTED:custom_header]")
        == "X-Corp-Key: [REDACTED:custom_header]"
    )

    assert classify_standalone_secret("   ") is None
    assert classify_standalone_secret(sample_corp, extra_patterns=(custom,)) == "custom_corp_key"
    assert classify_standalone_secret("plain-text") is None


def test_structured_json_and_json_string_sanitization() -> None:
    secrets = _synthetic_secrets()
    sanitizer = DefaultOutputSanitizer()

    raw_payload: dict[str, Any] = {
        "author": "alice",
        "token_count": 42,
        "password": "short_password",
        "empty_secret": "",
        "null_secret": None,
        "credentials": {"user": "root", "pass": "1234"},
        "aws_key": secrets["aws_access_key"],
        "nested": {
            "items": [
                {"note": f"leaked {secrets['github_pat_classic']}", "ok": True, "score": 1.5},
                {"nan_val": float("nan"), "inf_val": float("inf"), "raw_bytes": b"hello"},
                ("tuple_item", object()),
            ]
        },
        f"key_with_{secrets['aws_access_key']}": "value",
    }

    sanitized = sanitizer.sanitize_json(raw_payload)
    assert sanitized["author"] == "alice"
    assert sanitized["token_count"] == 42
    assert sanitized["password"] == redaction_tag("sensitive_field")
    assert sanitized["empty_secret"] == ""
    assert sanitized["null_secret"] is None
    assert sanitized["credentials"] == redaction_tag("sensitive_field")
    assert sanitized["aws_key"] == redaction_tag("aws_access_key")
    assert secrets["github_pat_classic"] not in sanitized["nested"]["items"][0]["note"]
    assert "[REDACTED:github_token]" in sanitized["nested"]["items"][0]["note"]
    assert sanitized["nested"]["items"][1]["nan_val"] is None
    assert sanitized["nested"]["items"][1]["inf_val"] is None
    assert sanitized["nested"]["items"][1]["raw_bytes"] == "hello"
    assert isinstance(sanitized["nested"]["items"][2], list)
    assert f"key_with_{redaction_tag('aws_access_key')}" in sanitized

    # JSON-encoded strings passed to sanitize(str) are also structurally sanitized.
    json_str = json.dumps(
        {
            "author": "bob",
            "password": "my-db-password",
            "jwt_field": secrets["jwt"],
        }
    )
    sanitized_str = sanitizer.sanitize(json_str)
    parsed = json.loads(sanitized_str)
    assert parsed == {
        "author": "bob",
        "password": "[REDACTED:sensitive_field]",
        "jwt_field": "[REDACTED:jwt]",
    }

    # JSON primitive (non-container) and malformed JSON fall back cleanly to text path.
    assert sanitizer.sanitize("") == ""
    assert sanitizer.sanitize('"just a string"') == '"just a string"'
    assert sanitizer.sanitize("{not valid json password=abc}") == (
        "{not valid json password=[REDACTED:generic_secret]}"
    )
    assert sanitizer.sanitize('{"broken": "json", password=abc') == (
        '{"broken": "json", password=[REDACTED:generic_secret]'
    )

    # Embedded JSON/dict-repr with escaped quotes inside values redacts the full credential.
    escaped_double = r'log: {"password": "prefix\"sensitive-suffix", "user": "alice"}'
    assert (
        sanitizer.sanitize(escaped_double)
        == 'log: {"password": "[REDACTED:generic_secret]", "user": "alice"}'
    )
    escaped_single = r"log: {'api_key': 'prefix\'sensitive-suffix', 'user': 'alice'}"
    assert (
        sanitizer.sanitize(escaped_single)
        == "log: {'api_key': '[REDACTED:generic_secret]', 'user': 'alice'}"
    )
    escaped_backslash = r'log: {"password": "trailing-slash\\", "user": "alice"}'
    assert (
        sanitizer.sanitize(escaped_backslash)
        == 'log: {"password": "[REDACTED:generic_secret]", "user": "alice"}'
    )

    # JSON container prefix detection handles objects, arrays, and non-JSON brackets.
    assert _looks_like_json_container("") is False
    assert _looks_like_json_container("{") is False
    assert _looks_like_json_container("[") is False
    assert _looks_like_json_container("{}") is True
    assert _looks_like_json_container("[]") is True
    assert _looks_like_json_container("[true, false]") is True
    assert _looks_like_json_container("[1, 2, 3]") is True
    assert _looks_like_json_container("[INFO] plain log line") is False
    assert _looks_like_json_container("[true_story] plain log") is False


def test_max_json_depth_limit() -> None:
    sanitizer = DefaultOutputSanitizer(max_json_depth=2)
    deep_dict = {"a": {"b": {"c": "hidden"}}}
    result_dict = sanitizer.sanitize_json(deep_dict)
    assert result_dict == {"a": {"b": "[REDACTED:max_depth_exceeded]"}}

    deep_list = [[[1, 2]]]
    result_list = sanitizer.sanitize_json(deep_list)
    assert result_list == [["[REDACTED:max_depth_exceeded]"]]


def test_utf8_byte_truncation_and_structured_bounds() -> None:
    assert _decode_utf8_prefix(b"abc", 0) == ""
    # Multi-byte emoji (4 bytes in UTF-8) never splits mid-codepoint.
    emoji_bytes = "a😀b".encode()
    assert _decode_utf8_prefix(emoji_bytes, 3) == "a"
    assert _decode_utf8_prefix(b"\xf0\x9f\x98", 3) == ""

    notice = "\n[TRUNCATED]"
    sanitizer = DefaultOutputSanitizer(max_output_bytes=128, truncation_notice=notice)

    # Multi-byte payload exceeding 128 bytes.
    big_text = "😀" * 50  # 200 UTF-8 bytes
    truncated = sanitizer.sanitize(big_text)
    assert len(truncated.encode("utf-8")) <= 128
    assert truncated.endswith(notice)

    # Oversized structured JSON returns a bounded wrapper strictly within max_output_bytes.
    big_json = {"items": ["data-" + str(i) for i in range(100)]}
    bounded_json = sanitizer.sanitize_json(big_json)
    assert bounded_json["truncated"] is True
    assert bounded_json["notice"] == "[TRUNCATED]"
    assert len(json.dumps(bounded_json, ensure_ascii=False).encode("utf-8")) <= 128

    # Tight budget where notice exceeds structured wrapper budget trims notice safely.
    very_tight = DefaultOutputSanitizer(max_output_bytes=128, truncation_notice="x" * 110)
    very_tight_res = very_tight.sanitize_json({"payload": "y" * 500})
    assert very_tight_res["truncated"] is True
    assert len(json.dumps(very_tight_res, ensure_ascii=False).encode("utf-8")) <= 128

    # Tight budget where base wrapper fits but preview skeleton has <= 0 remaining bytes.
    no_preview_room = DefaultOutputSanitizer(max_output_bytes=128, truncation_notice="x" * 85)
    no_preview_res = no_preview_room.sanitize_json({"payload": "y" * 500})
    assert no_preview_res == {"truncated": True, "notice": "x" * 85}
    assert len(json.dumps(no_preview_res, ensure_ascii=False).encode("utf-8")) <= 128

    # Even tighter: preview budget reduces to 0 when escaped chars cause overhead.
    # len('{"truncated": true, "notice": "' + 'x'*75 + '", "preview": ""}') == 124 -> remaining = 4,
    # while 4 bytes of '{"k"' JSON-escape to '{\"k\"' (+2 bytes) and shrink to empty preview.
    tight_quotes = DefaultOutputSanitizer(max_output_bytes=128, truncation_notice="x" * 78)
    quote_res = tight_quotes.sanitize_json('"' * 300)
    assert quote_res["truncated"] is True
    assert quote_res["preview"] == ""
    assert len(json.dumps(quote_res, ensure_ascii=False).encode("utf-8")) <= 128

    # Oversized JSON container exceeding max_scan_bytes fails closed safely.
    scan_limited = DefaultOutputSanitizer(
        max_output_bytes=256,
        max_scan_bytes=512,
        truncation_notice="\n[TRUNCATED]",
    )
    oversized_json_str = json.dumps({"msg": "a" * 800})
    assert scan_limited.sanitize(oversized_json_str) == SAFE_FALLBACK_MESSAGE

    # Oversized plain text (including bracketed log prefixes) still redacts & truncates.
    oversized_log = "[INFO] " + ("a" * 800)
    scan_out = scan_limited.sanitize(oversized_log)
    assert len(scan_out.encode("utf-8")) <= 256
    assert scan_out.endswith("\n[TRUNCATED]")
    assert strip_trailing_partial_token("prefix tail_token") == "prefix "
    assert strip_trailing_partial_token("trailing space ") == "trailing space "


def test_error_message_scrubbing_and_fail_closed() -> None:
    secrets = _synthetic_secrets()
    sanitizer = DefaultOutputSanitizer(max_error_bytes=200)

    err = RuntimeError(
        f"\x1b[31mFailed connecting to https://admin:DbPass99@db.internal "
        f"with Bearer {secrets['bearer']}\n\x00token={secrets['github_pat_classic']}\x1b[0m"
    )
    scrubbed = sanitizer.sanitize_error(err)
    assert "DbPass99" not in scrubbed
    assert secrets["bearer"] not in scrubbed
    assert secrets["github_pat_classic"] not in scrubbed
    assert "\x1b" not in scrubbed
    assert "\x00" not in scrubbed
    assert "\n" not in scrubbed
    assert scrubbed.startswith("RuntimeError: ")
    assert "[REDACTED:url_credentials]" in scrubbed
    assert len(scrubbed.encode("utf-8")) <= 200

    # Exception with empty message.
    assert sanitizer.sanitize_error(ValueError()) == "ValueError"
    assert sanitizer.sanitize_error(ValueError(), include_type=False) == SAFE_ERROR_MESSAGE

    # Plain string error via convenience helper.
    plain_scrubbed = sanitize_error_message(f"Auth failed: {secrets['aws_access_key']}")
    assert secrets["aws_access_key"] not in plain_scrubbed
    assert "[REDACTED:aws_access_key]" in plain_scrubbed

    # Custom sanitizer passed to convenience helper.
    custom_scrubbed = sanitize_error_message(
        RuntimeError("x" * 300),
        sanitizer=DefaultOutputSanitizer(max_error_bytes=128, truncation_notice=" [CUT]"),
    )
    assert len(custom_scrubbed.encode("utf-8")) <= 128
    assert custom_scrubbed.endswith(" [CUT]")

    # Non-string / non-exception error fails closed.
    assert sanitizer.sanitize_error(12345) == SAFE_ERROR_MESSAGE  # type: ignore[arg-type]


def test_fail_closed_on_unexpected_internal_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    sanitizer = DefaultOutputSanitizer()

    # Non-string payload passed to sanitize() fails closed.
    assert sanitizer.sanitize(None) == SAFE_FALLBACK_MESSAGE  # type: ignore[arg-type]

    # Internal failure during redaction returns safe fallback, never raw input.
    def _boom(_text: str) -> str:
        raise RuntimeError("unexpected regex failure")

    monkeypatch.setattr(sanitizer, "_redact_window", _boom)
    assert sanitizer.sanitize("raw secret payload") == SAFE_FALLBACK_MESSAGE
    assert sanitizer.sanitize_json({"k": "raw secret"}) == {"error": SAFE_FALLBACK_MESSAGE}
    assert sanitizer.sanitize_error(RuntimeError("raw secret")) == SAFE_ERROR_MESSAGE
