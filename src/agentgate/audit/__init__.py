"""Append-only, hash-chained JSONL audit logger."""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from pydantic import BaseModel, ConfigDict

from agentgate.types import Action


class AuditRecord(BaseModel):
    """Structured tamper-evident audit record for every tool invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp: datetime
    session_id: str
    agent_id: str
    tool_name: str
    args_sha256: str
    redacted_args_preview: str
    matched_rule_id: str | None
    decision: Action
    approver: str | None = None
    prev_hash: str
    record_hash: str


class AuditLogger(Protocol):
    """Interface for append-only tamper-evident audit loggers."""

    def append(self, record: AuditRecord) -> None:
        """Atomically persist an audit record."""
        ...


__all__ = ["AuditLogger", "AuditRecord"]
