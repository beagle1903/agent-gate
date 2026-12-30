"""Response and egress sanitizer for secret redaction and payload bounds."""

from __future__ import annotations

from typing import Protocol

from agentgate.sanitizer.patterns import (
    DEFAULT_SECRET_PATTERNS,
    SecretPattern,
    is_sensitive_key,
    redaction_tag,
    shannon_entropy,
)
from agentgate.sanitizer.sanitizer import (
    DEFAULT_MAX_ERROR_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TRUNCATION_NOTICE,
    SAFE_ERROR_MESSAGE,
    SAFE_FALLBACK_MESSAGE,
    DefaultOutputSanitizer,
    SanitizerConfig,
    sanitize_error_message,
)


class OutputSanitizer(Protocol):
    """Interface for inspecting and redacting untrusted upstream tool outputs."""

    def sanitize(self, payload: str) -> str:
        """Redact secrets and enforce maximum output size before returning to an LLM."""
        ...


__all__ = [
    "DEFAULT_MAX_ERROR_BYTES",
    "DEFAULT_MAX_OUTPUT_BYTES",
    "DEFAULT_SECRET_PATTERNS",
    "DEFAULT_TRUNCATION_NOTICE",
    "DefaultOutputSanitizer",
    "OutputSanitizer",
    "SAFE_ERROR_MESSAGE",
    "SAFE_FALLBACK_MESSAGE",
    "SanitizerConfig",
    "SecretPattern",
    "is_sensitive_key",
    "redaction_tag",
    "sanitize_error_message",
    "shannon_entropy",
]
