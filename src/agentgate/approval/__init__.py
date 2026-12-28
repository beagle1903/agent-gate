"""Asynchronous human-in-the-loop approval gate."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from agentgate.types import Decision, ToolRequest


class ApprovalOutcome(StrEnum):
    """Outcome of a human approval request."""

    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"


class ApprovalProvider(Protocol):
    """Interface for human-in-the-loop approval hooks (CLI, webhook, chat)."""

    async def request_approval(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        timeout_seconds: float,
    ) -> ApprovalOutcome:
        """Request explicit approval; timeouts and errors must fail closed."""
        ...


__all__ = ["ApprovalOutcome", "ApprovalProvider"]
