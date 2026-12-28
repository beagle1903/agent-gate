"""Core domain types for AgentGate.

All input models enforce strict validation (`extra="forbid"`) and default to
fail-closed (`Action.DENY`) authorization semantics.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Action(StrEnum):
    """Deterministic authorization outcomes."""

    ALLOW = "allow"
    DENY = "deny"
    DRY_RUN = "dry_run"
    REQUIRE_APPROVAL = "require_approval"


class ToolRequest(BaseModel):
    """Untrusted tool-call request emitted by an AI agent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)


class Decision(BaseModel):
    """Deterministic policy decision returned by the policy engine."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Action = Action.DENY
    rule_id: str | None = None
    reason: str = "Denied by default (fail-closed)."
