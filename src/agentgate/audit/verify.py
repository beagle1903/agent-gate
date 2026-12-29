"""Offline verification of hash-chained JSONL audit logs."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from agentgate.audit.exceptions import AuditVerificationError
from agentgate.audit.records import (
    GENESIS_HASH,
    AuditRecord,
    _describe_validation_error,
    canonical_record_line,
    compute_record_hash,
)

MAX_RECORD_BYTES: Final = 64 * 1024


class IssueKind(StrEnum):
    """Categories of audit log integrity failures."""

    IO_ERROR = "io_error"
    INCOMPLETE_LINE = "incomplete_line"
    MALFORMED_JSON = "malformed_json"
    INVALID_RECORD = "invalid_record"
    NON_CANONICAL = "non_canonical"
    HASH_MISMATCH = "hash_mismatch"
    CHAIN_BREAK = "chain_break"
    HEAD_MISMATCH = "head_mismatch"


@dataclass(frozen=True, slots=True)
class VerificationIssue:
    """A single integrity failure pinned to a 1-based line number (0 = file)."""

    line: int
    kind: IssueKind
    message: str

    def __str__(self) -> str:
        return f"line {self.line} [{self.kind.value}]: {self.message}"


@dataclass(frozen=True, slots=True)
class AuditVerificationReport:
    """Result of :func:`verify_audit_log`.

    ``head_hash`` is the ``record_hash`` of the last parseable record and is
    only trustworthy when :attr:`ok` is True.
    """

    path: Path
    record_count: int
    head_hash: str
    issues: tuple[VerificationIssue, ...]

    @property
    def ok(self) -> bool:
        return not self.issues

    def summary(self) -> str:
        if self.ok:
            return (
                f"audit log {self.path} OK: {self.record_count} record(s) verified, "
                f"head={self.head_hash}"
            )
        lines = [f"audit log {self.path} FAILED verification ({len(self.issues)} issue(s)):"]
        lines.extend(f"  {issue}" for issue in self.issues)
        return "\n".join(lines)

    def raise_if_invalid(self) -> None:
        if not self.ok:
            raise AuditVerificationError(self)


class _LineError(Exception):
    def __init__(self, kind: IssueKind, message: str) -> None:
        super().__init__(message)
        self.kind = kind
        self.message = message


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in record")
        result[key] = value
    return result


def _reject_constant(_: str) -> object:
    raise ValueError("non-finite number in record")


def _parse_record_line(raw: bytes) -> AuditRecord:
    """Parse one line (without its newline) into a canonical ``AuditRecord``."""
    if len(raw) > MAX_RECORD_BYTES:
        raise _LineError(IssueKind.INVALID_RECORD, "record exceeds maximum size")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise _LineError(IssueKind.MALFORMED_JSON, "record is not ASCII-encoded JSON") from None
    try:
        obj = json.loads(
            text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant
        )
    except json.JSONDecodeError as exc:
        raise _LineError(IssueKind.MALFORMED_JSON, f"invalid JSON: {exc.msg}") from None
    except (ValueError, RecursionError) as exc:
        raise _LineError(IssueKind.MALFORMED_JSON, f"invalid JSON: {exc}") from None
    if not isinstance(obj, dict):
        raise _LineError(IssueKind.INVALID_RECORD, "record is not a JSON object")
    try:
        record = AuditRecord.model_validate(obj)
    except ValidationError as exc:
        raise _LineError(IssueKind.INVALID_RECORD, _describe_validation_error(exc)) from None
    if canonical_record_line(record) != raw + b"\n":
        raise _LineError(
            IssueKind.NON_CANONICAL,
            "record is not canonically encoded (fields altered or re-serialized)",
        )
    return record


def _describe_chain_break(prev_hash: str, expected: str, seen: dict[str, int]) -> str:
    if prev_hash in seen:
        return (
            f"prev_hash references the record at line {seen[prev_hash]} instead of the "
            "immediately preceding record (records reordered, replayed, or inserted)"
        )
    if expected == GENESIS_HASH:
        return "first record does not link to the genesis hash (leading records deleted)"
    if prev_hash == GENESIS_HASH:
        return "record links to the genesis hash mid-log (logs spliced or records inserted)"
    return (
        "prev_hash does not match the preceding record (records deleted, or the "
        "preceding record was modified and re-hashed)"
    )


def verify_audit_log(
    path: str | os.PathLike[str], *, expected_head_hash: str | None = None
) -> AuditVerificationReport:
    """Validate the entire hash chain of a JSONL audit log.

    Every line is checked for canonical encoding, schema validity, a correct
    ``record_hash``, and a ``prev_hash`` that links to the preceding record
    (or the genesis hash for line 1). Verification continues past failures so
    every modified, deleted, inserted, or reordered record is pinpointed.

    Removing records from the *end* of a log cannot be detected from the log
    alone; pass a previously anchored ``expected_head_hash`` to detect it.
    """
    log_path = Path(path)
    issues: list[VerificationIssue] = []
    seen: dict[str, int] = {}
    record_count = 0
    last_line = 0
    head_hash = GENESIS_HASH
    expected_prev: str | None = GENESIS_HASH

    try:
        with log_path.open("rb") as handle:
            for line_no, raw in enumerate(handle, start=1):
                last_line = line_no
                if not raw.endswith(b"\n"):
                    issues.append(
                        VerificationIssue(
                            line_no,
                            IssueKind.INCOMPLETE_LINE,
                            "final record is not newline-terminated (partial or truncated write)",
                        )
                    )
                    break
                try:
                    record = _parse_record_line(raw[:-1])
                except _LineError as err:
                    issues.append(VerificationIssue(line_no, err.kind, err.message))
                    expected_prev = None
                    continue
                record_count += 1
                if compute_record_hash(record) != record.record_hash:
                    issues.append(
                        VerificationIssue(
                            line_no,
                            IssueKind.HASH_MISMATCH,
                            "record_hash does not match record contents (record modified)",
                        )
                    )
                if expected_prev is not None and record.prev_hash != expected_prev:
                    issues.append(
                        VerificationIssue(
                            line_no,
                            IssueKind.CHAIN_BREAK,
                            _describe_chain_break(record.prev_hash, expected_prev, seen),
                        )
                    )
                seen.setdefault(record.record_hash, line_no)
                expected_prev = record.record_hash
                head_hash = record.record_hash
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        issues.append(VerificationIssue(0, IssueKind.IO_ERROR, f"cannot read audit log: {reason}"))

    if expected_head_hash is not None and head_hash != expected_head_hash:
        issues.append(
            VerificationIssue(
                last_line,
                IssueKind.HEAD_MISMATCH,
                "chain head does not match the expected head hash (log truncated, "
                "rolled back, or replaced)",
            )
        )

    return AuditVerificationReport(
        path=log_path,
        record_count=record_count,
        head_hash=head_hash,
        issues=tuple(issues),
    )
