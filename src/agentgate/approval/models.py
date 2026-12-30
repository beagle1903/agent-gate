"""Core models, configuration, and protocols for the approval gate."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Final, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentgate.types import Decision, ToolRequest

DEFAULT_APPROVAL_TIMEOUT_SECONDS: Final = 60.0
DEFAULT_MAX_ARGS_DISPLAY_BYTES: Final = 2_048
DEFAULT_MAX_FIELD_CHARS: Final = 256
DEFAULT_MAX_REASON_CHARS: Final = 512
DEFAULT_MAX_RESPONSE_BYTES: Final = 256


class ApprovalOutcome(StrEnum):
    """Outcome of a human approval request."""

    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"


class ApprovalResult(BaseModel):
    """Structured human-in-the-loop approval result with audit metadata.

    Defaults to fail-closed (`ApprovalOutcome.DENIED`).
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: ApprovalOutcome = ApprovalOutcome.DENIED
    approver: str | None = None
    responded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    reason: str = "Denied by default (fail-closed)."

    @field_validator("responded_at")
    @classmethod
    def _require_aware_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("responded_at must be timezone-aware")
        return value.astimezone(UTC)


class CLIApprovalConfig(BaseModel):
    """Strict, immutable configuration for ``CLIApprovalProvider``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    default_timeout_seconds: float = Field(
        default=DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        gt=0.0,
        le=86_400.0,
        allow_inf_nan=False,
    )
    max_args_display_bytes: int = Field(
        default=DEFAULT_MAX_ARGS_DISPLAY_BYTES,
        ge=128,
        le=65_536,
    )
    max_field_chars: int = Field(
        default=DEFAULT_MAX_FIELD_CHARS,
        ge=32,
        le=2_048,
    )
    max_reason_chars: int = Field(
        default=DEFAULT_MAX_REASON_CHARS,
        ge=64,
        le=4_096,
    )
    max_response_bytes: int = Field(
        default=DEFAULT_MAX_RESPONSE_BYTES,
        ge=16,
        le=4_096,
    )
    use_tty: bool = False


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


__all__ = [
    "ApprovalOutcome",
    "ApprovalProvider",
    "ApprovalResult",
    "CLIApprovalConfig",
    "DEFAULT_APPROVAL_TIMEOUT_SECONDS",
    "DEFAULT_MAX_ARGS_DISPLAY_BYTES",
    "DEFAULT_MAX_FIELD_CHARS",
    "DEFAULT_MAX_REASON_CHARS",
    "DEFAULT_MAX_RESPONSE_BYTES",
]
