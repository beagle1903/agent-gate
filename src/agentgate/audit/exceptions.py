"""Exception hierarchy for the audit subsystem.

Every failure to produce, persist, or verify an audit record is surfaced as an
explicit :class:`AuditError` so callers can fail closed (an unauditable tool
call must never reach the upstream tool). Messages never include argument
values or other agent-controlled payloads.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from agentgate.audit.verify import AuditVerificationReport


class AuditError(Exception):
    """Base class for all audit failures."""


class AuditSerializationError(AuditError):
    """Raised when a request cannot be canonically serialized into a record."""


class AuditWriteError(AuditError):
    """Raised when an audit record cannot be durably persisted."""


class AuditLockError(AuditWriteError):
    """Raised when the single-writer lock for an audit log cannot be acquired."""


class AuditChainError(AuditError):
    """Raised when an existing log or a supplied record breaks the hash chain."""


class AuditVerificationError(AuditError):
    """Raised by :meth:`AuditVerificationReport.raise_if_invalid`."""

    def __init__(self, report: AuditVerificationReport) -> None:
        super().__init__(report.summary())
        self.report = report
