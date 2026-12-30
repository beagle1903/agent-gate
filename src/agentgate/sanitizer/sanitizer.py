"""Default fail-closed output sanitizer for AgentGate tool responses and errors."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentgate.sanitizer.patterns import (
    DEFAULT_SECRET_PATTERNS,
    SecretPattern,
    classify_standalone_secret,
    is_sensitive_key,
    redact_high_entropy_tokens,
    redaction_tag,
    strip_trailing_partial_token,
)

DEFAULT_MAX_OUTPUT_BYTES: Final = 65_536
DEFAULT_MAX_ERROR_BYTES: Final = 1_024
DEFAULT_MIN_SCAN_BYTES: Final = 262_144
DEFAULT_TRUNCATION_NOTICE: Final = "\n...[TRUNCATED: output exceeded maximum byte limit]"

SAFE_FALLBACK_MESSAGE: Final = "[SANITIZATION_ERROR: upstream output blocked for safety]"
SAFE_ERROR_MESSAGE: Final = "Upstream tool execution failed (details redacted)."

_ANSI_ESCAPE_RE: Final = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WHITESPACE_COLLAPSE_RE: Final = re.compile(r"[\r\n\t]+")
_PARTIAL_REDACTION_TAG_RE: Final = re.compile(r"\[REDACTED(?::[a-z0-9_]*)?\Z")
_JSON_ARRAY_VALUE_RE: Final = re.compile(
    r"^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)[ \t\r\n]*(?:,|\]|$)"
)


def _looks_like_json_container(text: str) -> bool:
    """Return ``True`` if ``text`` begins with a JSON object or array prefix."""
    stripped = text.lstrip()
    if not stripped:
        return False
    first = stripped[0]
    if first == "{":
        after = stripped[1:].lstrip()
        return bool(after) and after[0] in ('"', "}")
    if first == "[":
        after = stripped[1:].lstrip()
        if not after:
            return False
        if after[0] in ("{", "[", '"', "]"):
            return True
        return _JSON_ARRAY_VALUE_RE.match(after[:64]) is not None
    return False


class SanitizerConfig(BaseModel):
    """Strict, immutable configuration for ``DefaultOutputSanitizer``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_output_bytes: int = Field(default=DEFAULT_MAX_OUTPUT_BYTES, ge=128)
    max_error_bytes: int = Field(default=DEFAULT_MAX_ERROR_BYTES, ge=128)
    max_scan_bytes: int | None = Field(default=None, ge=256)
    max_json_depth: int = Field(default=32, ge=1, le=128)
    entropy_enabled: bool = True
    entropy_threshold: float = Field(default=3.8, ge=1.0, le=8.0)
    hex_entropy_threshold: float = Field(default=3.0, ge=1.0, le=4.0)
    min_entropy_token_length: int = Field(default=20, ge=8, le=128)
    truncation_notice: str = DEFAULT_TRUNCATION_NOTICE

    @model_validator(mode="after")
    def _validate_bounds(self) -> SanitizerConfig:
        notice_bytes = len(self.truncation_notice.encode("utf-8"))
        if notice_bytes >= self.max_output_bytes:
            raise ValueError("truncation_notice byte length must be smaller than max_output_bytes")
        if notice_bytes >= self.max_error_bytes:
            raise ValueError("truncation_notice byte length must be smaller than max_error_bytes")
        if self.max_scan_bytes is not None and self.max_scan_bytes < self.max_output_bytes:
            raise ValueError("max_scan_bytes must be >= max_output_bytes")
        return self

    @property
    def effective_scan_bytes(self) -> int:
        """Maximum UTF-8 bytes scanned before slicing oversized inputs."""
        if self.max_scan_bytes is not None:
            return self.max_scan_bytes
        return max(self.max_output_bytes * 4, DEFAULT_MIN_SCAN_BYTES)


def _decode_utf8_prefix(data: bytes, max_bytes: int) -> str:
    """Decode the longest valid UTF-8 prefix of ``data`` within ``max_bytes``."""
    if max_bytes <= 0:
        return ""
    sliced = data[:max_bytes]
    while sliced:
        try:
            return sliced.decode("utf-8")
        except UnicodeDecodeError:
            sliced = sliced[:-1]
    return ""


def _truncate_utf8_bytes(
    text: str,
    max_bytes: int,
    notice: str,
    *,
    force_notice: bool = False,
) -> tuple[str, bool]:
    """Enforce a strict UTF-8 byte ceiling with an explicit truncation notice."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes and not force_notice:
        return text, False

    notice_bytes = notice.encode("utf-8")
    budget = max_bytes - len(notice_bytes)
    prefix = _decode_utf8_prefix(encoded, budget)
    # Avoid leaving a broken partial "[REDACTED:..." marker right before the notice.
    prefix = _PARTIAL_REDACTION_TAG_RE.sub("", prefix)
    return prefix + notice, True


class DefaultOutputSanitizer:
    """Deterministic, fail-closed sanitizer for upstream tool outputs and errors.

    Conforms to ``OutputSanitizer`` and supports plain text, multiline text,
    JSON-encoded strings, structured JSON Python payloads, and exception/error
    messages.
    """

    def __init__(
        self,
        config: SanitizerConfig | None = None,
        *,
        max_output_bytes: int | None = None,
        max_error_bytes: int | None = None,
        max_scan_bytes: int | None = None,
        max_json_depth: int | None = None,
        entropy_enabled: bool | None = None,
        entropy_threshold: float | None = None,
        hex_entropy_threshold: float | None = None,
        min_entropy_token_length: int | None = None,
        truncation_notice: str | None = None,
        extra_patterns: Sequence[SecretPattern] = (),
    ) -> None:
        base = config if config is not None else SanitizerConfig()
        overrides: dict[str, Any] = {}
        if max_output_bytes is not None:
            overrides["max_output_bytes"] = max_output_bytes
        if max_error_bytes is not None:
            overrides["max_error_bytes"] = max_error_bytes
        if max_scan_bytes is not None:
            overrides["max_scan_bytes"] = max_scan_bytes
        if max_json_depth is not None:
            overrides["max_json_depth"] = max_json_depth
        if entropy_enabled is not None:
            overrides["entropy_enabled"] = entropy_enabled
        if entropy_threshold is not None:
            overrides["entropy_threshold"] = entropy_threshold
        if hex_entropy_threshold is not None:
            overrides["hex_entropy_threshold"] = hex_entropy_threshold
        if min_entropy_token_length is not None:
            overrides["min_entropy_token_length"] = min_entropy_token_length
        if truncation_notice is not None:
            overrides["truncation_notice"] = truncation_notice

        if overrides:
            merged = base.model_dump()
            merged.update(overrides)
            self._config = SanitizerConfig.model_validate(merged)
        else:
            self._config = base

        self._extra_patterns: tuple[SecretPattern, ...] = tuple(extra_patterns)
        self._patterns: tuple[SecretPattern, ...] = (
            *DEFAULT_SECRET_PATTERNS,
            *self._extra_patterns,
        )

    @property
    def config(self) -> SanitizerConfig:
        """Return the immutable sanitizer configuration."""
        return self._config

    def _redact_window(self, text: str) -> str:
        """Apply all deterministic regex rules and optional entropy detection."""
        result = text
        for rule in self._patterns:
            result = rule.redact(result)
        if self._config.entropy_enabled:
            result = redact_high_entropy_tokens(
                result,
                min_length=self._config.min_entropy_token_length,
                entropy_threshold=self._config.entropy_threshold,
                hex_entropy_threshold=self._config.hex_entropy_threshold,
            )
        return result

    def _sanitize_text_internal(self, text: str, *, max_bytes: int) -> str:
        """Redact and bound a plain-text string within ``max_bytes`` UTF-8 bytes."""
        encoded = text.encode("utf-8")
        scan_limit = self._config.effective_scan_bytes
        presliced = len(encoded) > scan_limit
        if presliced:
            window = _decode_utf8_prefix(encoded, scan_limit)
            window = strip_trailing_partial_token(window)
        else:
            window = text

        redacted = self._redact_window(window)
        bounded, _ = _truncate_utf8_bytes(
            redacted,
            max_bytes,
            self._config.truncation_notice,
            force_notice=presliced,
        )
        return bounded

    def _redact_sensitive_value(self, value: Any) -> Any:
        """Redact a value stored under a sensitive key in structured JSON."""
        if value is None:
            return None
        if isinstance(value, str):
            if value == "":
                return ""
            specific = classify_standalone_secret(value, extra_patterns=self._extra_patterns)
            return redaction_tag(specific if specific is not None else "sensitive_field")
        return redaction_tag("sensitive_field")

    def _sanitize_structured_value(self, value: Any, *, depth: int) -> Any:
        """Recursively sanitize a parsed JSON value."""
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        if isinstance(value, str):
            return self._sanitize_text_internal(value, max_bytes=self._config.max_output_bytes)
        if isinstance(value, bytes):
            decoded = value.decode("utf-8", errors="replace")
            return self._sanitize_text_internal(decoded, max_bytes=self._config.max_output_bytes)
        if isinstance(value, Mapping):
            if depth >= self._config.max_json_depth:
                return redaction_tag("max_depth_exceeded")
            sanitized_map: dict[str, Any] = {}
            for raw_key, item in value.items():
                key_str = str(raw_key)
                safe_key = self._sanitize_text_internal(
                    key_str,
                    max_bytes=min(256, self._config.max_output_bytes),
                )
                if is_sensitive_key(key_str):
                    sanitized_map[safe_key] = self._redact_sensitive_value(item)
                else:
                    sanitized_map[safe_key] = self._sanitize_structured_value(
                        item,
                        depth=depth + 1,
                    )
            return sanitized_map
        if isinstance(value, list | tuple):
            if depth >= self._config.max_json_depth:
                return redaction_tag("max_depth_exceeded")
            return [self._sanitize_structured_value(item, depth=depth + 1) for item in value]
        return self._sanitize_text_internal(str(value), max_bytes=self._config.max_output_bytes)

    def _bound_structured_payload(self, sanitized: Any) -> Any:
        """Ensure serialized JSON stays within ``max_output_bytes`` UTF-8 bytes."""
        serialized = json.dumps(sanitized, ensure_ascii=False)
        if len(serialized.encode("utf-8")) <= self._config.max_output_bytes:
            return sanitized

        notice = self._config.truncation_notice.strip()
        base_wrapper: dict[str, Any] = {"truncated": True, "notice": notice}
        base_encoded = json.dumps(base_wrapper, ensure_ascii=False).encode("utf-8")
        if len(base_encoded) > self._config.max_output_bytes:
            # Trim notice so the minimal truncated envelope always fits strictly.
            empty_notice = json.dumps(
                {"truncated": True, "notice": ""},
                ensure_ascii=False,
            ).encode("utf-8")
            notice_budget = max(0, self._config.max_output_bytes - len(empty_notice))
            notice = _decode_utf8_prefix(notice.encode("utf-8"), notice_budget)
            return {"truncated": True, "notice": notice}

        skeleton = json.dumps(
            {"truncated": True, "notice": notice, "preview": ""},
            ensure_ascii=False,
        )
        remaining = self._config.max_output_bytes - len(skeleton.encode("utf-8"))
        if remaining <= 0:
            return {"truncated": True, "notice": notice}

        # Shrink preview conservatively until standard JSON serialization fits strictly.
        preview_budget = remaining
        raw_bytes = json.dumps(
            sanitized,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        while preview_budget > 0:
            candidate_preview = _decode_utf8_prefix(raw_bytes, preview_budget)
            candidate_preview = _PARTIAL_REDACTION_TAG_RE.sub("", candidate_preview)
            wrapper = {
                "truncated": True,
                "notice": notice,
                "preview": candidate_preview,
            }
            encoded_wrapper = json.dumps(wrapper, ensure_ascii=False).encode("utf-8")
            if len(encoded_wrapper) <= self._config.max_output_bytes:
                return wrapper
            excess = len(encoded_wrapper) - self._config.max_output_bytes
            preview_budget -= max(1, excess)

        return {"truncated": True, "notice": notice, "preview": ""}

    def _parse_json_container(self, payload: str) -> dict[str, Any] | list[Any] | None:
        """Parse ``payload`` as a JSON object/array, returning ``None`` if invalid."""
        try:
            parsed: dict[str, Any] | list[Any] = json.loads(payload.strip())
        except (ValueError, RecursionError):
            return None
        return parsed

    def sanitize(self, payload: str) -> str:
        """Redact secrets and enforce maximum byte bounds on a text or JSON string.

        Fails closed: if ``payload`` is not a string, is an oversized JSON
        container that cannot be safely decoded within ``effective_scan_bytes``,
        or sanitization fails unexpectedly, returns ``SAFE_FALLBACK_MESSAGE``
        instead of raw output.
        """
        try:
            if not isinstance(payload, str):
                return SAFE_FALLBACK_MESSAGE

            if _looks_like_json_container(payload):
                if len(payload.encode("utf-8")) > self._config.effective_scan_bytes:
                    return SAFE_FALLBACK_MESSAGE
                parsed_json = self._parse_json_container(payload)
                if parsed_json is not None:
                    sanitized_obj = self._sanitize_structured_value(parsed_json, depth=0)
                    serialized = json.dumps(sanitized_obj, ensure_ascii=False)
                    bounded, _ = _truncate_utf8_bytes(
                        serialized,
                        self._config.max_output_bytes,
                        self._config.truncation_notice,
                    )
                    return bounded

            return self._sanitize_text_internal(payload, max_bytes=self._config.max_output_bytes)
        except Exception:
            return SAFE_FALLBACK_MESSAGE

    def sanitize_json(self, payload: Any) -> Any:
        """Redact secrets and enforce payload bounds on a structured JSON value.

        Fails closed: returns a safe generic error dict on unexpected failures.
        """
        try:
            sanitized = self._sanitize_structured_value(payload, depth=0)
            return self._bound_structured_payload(sanitized)
        except Exception:
            return {"error": SAFE_FALLBACK_MESSAGE}

    def sanitize_error(
        self,
        error: BaseException | str,
        *,
        include_type: bool = True,
    ) -> str:
        """Scrub secrets, control characters, and excess bytes from an error/exception.

        Fails closed: returns ``SAFE_ERROR_MESSAGE`` if inspecting or sanitizing
        the error raises an exception.
        """
        try:
            if isinstance(error, BaseException):
                err_type = type(error).__name__
                raw_text = str(error)
            elif isinstance(error, str):
                err_type = ""
                raw_text = error
            else:
                return SAFE_ERROR_MESSAGE

            cleaned = _ANSI_ESCAPE_RE.sub("", raw_text)
            cleaned = _WHITESPACE_COLLAPSE_RE.sub(" ", cleaned)
            cleaned = _CONTROL_CHAR_RE.sub("", cleaned).strip()

            redacted = self._sanitize_text_internal(
                cleaned,
                max_bytes=self._config.max_error_bytes,
            )

            if include_type and err_type:
                combined = f"{err_type}: {redacted}" if redacted else err_type
                bounded, _ = _truncate_utf8_bytes(
                    combined,
                    self._config.max_error_bytes,
                    self._config.truncation_notice,
                )
                return bounded

            return redacted if redacted else SAFE_ERROR_MESSAGE
        except Exception:
            return SAFE_ERROR_MESSAGE


_DEFAULT_ERROR_SANITIZER: Final = DefaultOutputSanitizer()


def sanitize_error_message(
    error: BaseException | str,
    *,
    sanitizer: DefaultOutputSanitizer | None = None,
    include_type: bool = True,
) -> str:
    """Convenience helper to scrub an exception or error string before returning to an LLM."""
    active = sanitizer if sanitizer is not None else _DEFAULT_ERROR_SANITIZER
    return active.sanitize_error(error, include_type=include_type)
