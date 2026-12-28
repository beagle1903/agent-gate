"""Scoped credential broker for approved upstream tool calls.

Raw upstream credentials must never be exposed to agents, logs, or error strings.
"""

from __future__ import annotations

from typing import Protocol

from agentgate.types import ToolRequest


class CredentialBroker(Protocol):
    """Interface for resolving short-lived, scoped credentials for approved calls."""

    async def resolve_headers(self, request: ToolRequest) -> dict[str, str]:
        """Return scoped authorization headers for an already-approved tool call."""
        ...


__all__ = ["CredentialBroker"]
