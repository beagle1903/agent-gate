"""Audit record model, canonical serialization, and hash chaining.

Hashing scheme (v1)::

    record_hash = sha256(b"agentgate.audit.v1\\n" + canonical_json(record - record_hash))

``canonical_json`` is UTF-8/ASCII JSON with sorted keys, compact separators,
``\\uXXXX`` escaping for non-ASCII, no NaN/Infinity, and timestamps rendered
as ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` in UTC. Because ``prev_hash`` is part of the
hashed payload, each record commits to the entire history before it. The
first record links to :data:`GENESIS_HASH`.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Annotated, Any, Final

from pydantic import BaseModel, ConfigDict, StringConstraints, ValidationError, field_validator

from agentgate.audit.exceptions import AuditSerializationError
from agentgate.audit.redaction import (
    MAX_PREVIEW_CHARS,
    Redactor,
    build_args_preview,
    sanitize_identifier,
)
from agentgate.types import Action, Decision, ToolRequest

GENESIS_HASH: Final = "0" * 64
HASH_DOMAIN: Final = b"agentgate.audit.v1\n"
MAX_ARGUMENT_DEPTH: Final = 64

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class AuditRecord(BaseModel):
    """Structured tamper-evident audit record for every tool invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    timestamp: datetime
    session_id: str
    agent_id: str
    tool_name: str
    args_sha256: Sha256Hex
    redacted_args_preview: str
    matched_rule_id: str | None
    decision: Action
    approver: str | None = None
    prev_hash: Sha256Hex
    record_hash: Sha256Hex

    @field_validator("timestamp")
    @classmethod
    def _require_aware_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(UTC)


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def format_timestamp(value: datetime) -> str:
    """Render a timezone-aware datetime in the canonical UTC audit format."""
    return value.astimezone(UTC).replace(tzinfo=None).isoformat(timespec="microseconds") + "Z"


def _record_payload(record: AuditRecord, *, include_hash: bool) -> dict[str, object]:
    payload: dict[str, object] = {
        "agent_id": record.agent_id,
        "approver": record.approver,
        "args_sha256": record.args_sha256,
        "decision": record.decision.value,
        "matched_rule_id": record.matched_rule_id,
        "prev_hash": record.prev_hash,
        "redacted_args_preview": record.redacted_args_preview,
        "session_id": record.session_id,
        "timestamp": format_timestamp(record.timestamp),
        "tool_name": record.tool_name,
    }
    if include_hash:
        payload["record_hash"] = record.record_hash
    return payload


def compute_record_hash(record: AuditRecord) -> str:
    """Compute the chained SHA-256 of a record (excluding ``record_hash``)."""
    payload = _canonical_json(_record_payload(record, include_hash=False))
    return hashlib.sha256(HASH_DOMAIN + payload).hexdigest()


def canonical_record_line(record: AuditRecord) -> bytes:
    """Serialize a record as one canonical, newline-terminated JSONL line."""
    return _canonical_json(_record_payload(record, include_hash=True)) + b"\n"


def _check_json_value(value: object, depth: int) -> None:
    if depth > MAX_ARGUMENT_DEPTH:
        raise AuditSerializationError("tool arguments are nested too deeply to audit")
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AuditSerializationError("tool arguments contain a non-finite number")
        return
    if isinstance(value, list | tuple):
        for item in value:
            _check_json_value(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise AuditSerializationError("tool arguments contain a non-string key")
            _check_json_value(item, depth + 1)
        return
    raise AuditSerializationError(
        f"tool arguments contain an unsupported type: {type(value).__name__}"
    )


def hash_arguments(arguments: Mapping[str, Any]) -> str:
    """Return the SHA-256 of the canonical JSON encoding of tool arguments.

    Raises:
        AuditSerializationError: If arguments are not plain, finite JSON data.
    """
    payload = dict(arguments)
    _check_json_value(payload, 0)
    try:
        encoded = _canonical_json(payload)
    except (TypeError, ValueError, RecursionError) as exc:
        raise AuditSerializationError("tool arguments cannot be canonically encoded") from exc
    return hashlib.sha256(encoded).hexdigest()


def _describe_validation_error(exc: ValidationError) -> str:
    parts = []
    for error in exc.errors(include_url=False, include_input=False):
        location = ".".join(str(part) for part in error["loc"]) or "<record>"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def build_audit_record(
    request: ToolRequest,
    decision: Decision,
    *,
    prev_hash: str,
    timestamp: datetime,
    approver: str | None = None,
    redactor: Redactor | None = None,
    preview_max_chars: int = MAX_PREVIEW_CHARS,
) -> AuditRecord:
    """Build a sealed (hashed) audit record linked to ``prev_hash``.

    Agent-controlled strings are bounded and redacted; arguments are stored
    only as a SHA-256 digest plus a redacted preview.
    """
    args_sha256 = hash_arguments(request.arguments)
    preview = build_args_preview(request.arguments, max_chars=preview_max_chars, redactor=redactor)
    try:
        unsealed = AuditRecord(
            timestamp=timestamp,
            session_id=sanitize_identifier(request.session_id, redactor=redactor),
            agent_id=sanitize_identifier(request.agent_id, redactor=redactor),
            tool_name=sanitize_identifier(request.tool_name, redactor=redactor),
            args_sha256=args_sha256,
            redacted_args_preview=preview,
            matched_rule_id=(
                None
                if decision.rule_id is None
                else sanitize_identifier(decision.rule_id, redactor=redactor)
            ),
            decision=decision.action,
            approver=None if approver is None else sanitize_identifier(approver, redactor=redactor),
            prev_hash=prev_hash,
            record_hash=GENESIS_HASH,
        )
    except ValidationError as exc:
        raise AuditSerializationError(
            f"invalid audit record: {_describe_validation_error(exc)}"
        ) from None
    return unsealed.model_copy(update={"record_hash": compute_record_hash(unsealed)})
