"""Append-only, hash-chained JSONL audit logger.

Every tool invocation (allowed or denied) is recorded as a canonical JSON line
whose ``record_hash`` commits to its contents and to the previous record's
hash, making modification, deletion, insertion, and reordering detectable via
:func:`verify_audit_log`.
"""

from __future__ import annotations

from typing import Protocol

from agentgate.audit.exceptions import (
    AuditChainError,
    AuditError,
    AuditLockError,
    AuditSerializationError,
    AuditVerificationError,
    AuditWriteError,
)
from agentgate.audit.logger import JsonlAuditLogger
from agentgate.audit.records import (
    GENESIS_HASH,
    AuditRecord,
    build_audit_record,
    canonical_record_line,
    compute_record_hash,
    hash_arguments,
)
from agentgate.audit.redaction import REDACTED, build_args_preview, redact_text
from agentgate.audit.verify import (
    AuditVerificationReport,
    IssueKind,
    VerificationIssue,
    verify_audit_log,
)


class AuditLogger(Protocol):
    """Interface for append-only tamper-evident audit loggers."""

    def append(self, record: AuditRecord) -> None:
        """Atomically persist an audit record."""
        ...


__all__ = [
    "GENESIS_HASH",
    "REDACTED",
    "AuditChainError",
    "AuditError",
    "AuditLockError",
    "AuditLogger",
    "AuditRecord",
    "AuditSerializationError",
    "AuditVerificationError",
    "AuditVerificationReport",
    "AuditWriteError",
    "IssueKind",
    "JsonlAuditLogger",
    "VerificationIssue",
    "build_args_preview",
    "build_audit_record",
    "canonical_record_line",
    "compute_record_hash",
    "hash_arguments",
    "redact_text",
    "verify_audit_log",
]
