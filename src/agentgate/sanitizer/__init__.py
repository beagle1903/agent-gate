"""Response and egress sanitizer for secret redaction and payload bounds."""

from __future__ import annotations

from typing import Protocol


class OutputSanitizer(Protocol):
    """Interface for inspecting and redacting untrusted upstream tool outputs."""

    def sanitize(self, payload: str) -> str:
        """Redact secrets and enforce maximum output size before returning to an LLM."""
        ...


__all__ = ["OutputSanitizer"]
