"""Unit tests for the tamper-evident hash-chained JSONL audit logger."""

from __future__ import annotations

import json
import os
import threading
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agentgate.audit import (
    GENESIS_HASH,
    REDACTED,
    AuditChainError,
    AuditLockError,
    AuditLogger,
    AuditRecord,
    AuditSerializationError,
    AuditVerificationError,
    AuditWriteError,
    IssueKind,
    JsonlAuditLogger,
    build_args_preview,
    build_audit_record,
    canonical_record_line,
    compute_record_hash,
    hash_arguments,
    redact_text,
    verify_audit_log,
)
from agentgate.audit.redaction import MAX_CONTAINER_ITEMS, MAX_PREVIEW_DEPTH, MAX_SCAN_CHARS
from agentgate.audit.verify import MAX_RECORD_BYTES
from agentgate.types import Action, Decision, ToolRequest


def _make_clock(start: datetime | None = None) -> Any:
    current = start or datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)

    def _next() -> datetime:
        nonlocal current
        value = current
        current = current + timedelta(seconds=1)
        return value

    return _next


def _make_request(
    tool_name: str = "aws_s3_list_objects",
    arguments: dict[str, Any] | None = None,
    session_id: str = "sess-001",
    agent_id: str = "agent-001",
) -> ToolRequest:
    return ToolRequest(
        tool_name=tool_name,
        arguments={} if arguments is None else arguments,
        session_id=session_id,
        agent_id=agent_id,
    )


def test_audit_record_requires_timezone_aware_timestamp() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        AuditRecord(
            timestamp=datetime(2026, 1, 1, 12, 0, 0),  # naive
            session_id="sess-1",
            agent_id="agent-1",
            tool_name="read_file",
            args_sha256="a" * 64,
            redacted_args_preview="{}",
            matched_rule_id=None,
            decision=Action.DENY,
            prev_hash=GENESIS_HASH,
            record_hash="b" * 64,
        )


def test_audit_record_normalizes_non_utc_timezone_to_utc() -> None:
    plus_two = timezone(timedelta(hours=2))
    ts = datetime(2026, 1, 1, 14, 0, 0, tzinfo=plus_two)
    rec = build_audit_record(
        _make_request(),
        Decision(action=Action.ALLOW, rule_id="allow-list", reason="ok"),
        prev_hash=GENESIS_HASH,
        timestamp=ts,
    )
    assert rec.timestamp == datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    line = canonical_record_line(rec).decode("ascii")
    assert '"timestamp":"2026-01-01T12:00:00.000000Z"' in line


def test_hash_arguments_is_deterministic_and_rejects_invalid_values() -> None:
    h1 = hash_arguments({"b": 2, "a": [1, True, None, 1.5, ("x",)]})
    h2 = hash_arguments({"a": [1, True, None, 1.5, ["x"]], "b": 2})
    assert h1 == h2
    assert len(h1) == 64

    with pytest.raises(AuditSerializationError, match="non-finite"):
        hash_arguments({"x": float("nan")})
    with pytest.raises(AuditSerializationError, match="non-finite"):
        hash_arguments({"x": float("inf")})
    with pytest.raises(AuditSerializationError, match="unsupported type"):
        hash_arguments({"x": object()})
    with pytest.raises(AuditSerializationError, match="non-string key"):
        hash_arguments({"nested": {1: "v"}})

    deep: dict[str, Any] = {}
    cursor = deep
    for _ in range(70):
        nxt: dict[str, Any] = {}
        cursor["a"] = nxt
        cursor = nxt
    with pytest.raises(AuditSerializationError, match="nested too deeply"):
        hash_arguments(deep)


def test_hash_arguments_handles_json_encoding_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(_: object) -> bytes:
        raise TypeError("cannot encode")

    monkeypatch.setattr("agentgate.audit.records._canonical_json", _boom)
    with pytest.raises(AuditSerializationError, match="canonically encoded"):
        hash_arguments({"ok": "value"})


def test_build_audit_record_validation_error_is_wrapped() -> None:
    with pytest.raises(AuditSerializationError, match="invalid audit record"):
        build_audit_record(
            _make_request(),
            Decision(action=Action.DENY),
            prev_hash="not-a-sha256",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        )


def test_redaction_and_preview_bounds() -> None:
    with pytest.raises(ValueError, match="max_chars"):
        build_args_preview({}, max_chars=16)

    preview = build_args_preview(
        {
            "api_key": "plaintext-secret-value",
            "password": "my-password",
            "nested": {"access_token": "tok-123", "safe": "hello", "flag": True, "empty": None},
            "big_int": 10**15,
            "small_int": 42,
            "bad_float": float("nan"),
            "big_float": 1e15,
            "small_float": 3.25,
            "custom_obj": object(),
            "many_items": list(range(MAX_CONTAINER_ITEMS + 5)),
            "deep": [[[[["too-deep"]]]]],
            "dup_a": "first",
        }
    )
    assert "plaintext-secret-value" not in preview
    assert "my-password" not in preview
    assert "tok-123" not in preview
    assert REDACTED in preview
    assert "[5 more]" in preview
    assert "[...]" in preview
    assert "<object>" in preview
    assert "42" in preview
    assert "3.25" in preview

    # Mapping with > MAX_CONTAINER_ITEMS and key collision after truncation
    big_map = {f"k{i:02d}": i for i in range(MAX_CONTAINER_ITEMS + 3)}
    big_preview = build_args_preview(big_map)
    assert "3 more" in big_preview

    # Two distinct keys that truncate to the same 64-char prefix
    prefix = "k" * 70
    colliding = {prefix + "1": "v1", prefix + "2": "v2"}
    colliding_preview = build_args_preview(colliding)
    assert "~" in colliding_preview

    # Deep mapping cutoff
    deep_map: dict[str, Any] = {"leaf": "ok"}
    for _ in range(MAX_PREVIEW_DEPTH + 1):
        deep_map = {"wrap": deep_map}
    assert "[...]" in build_args_preview(deep_map)

    # Preview overall max_chars truncation
    long_preview = build_args_preview({f"key_{i}": "val_" * 10 for i in range(10)}, max_chars=80)
    assert len(long_preview) <= 80
    assert long_preview.endswith("...[truncated]")


def test_redaction_text_and_custom_redactor() -> None:
    # High-entropy hex and base64-like tokens are redacted
    hex_digest = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    assert hex_digest not in redact_text(f"digest {hex_digest}")
    # Low-entropy or single-class long strings are preserved
    assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaa" in redact_text("aaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    # 2-class short token (<32 chars) is preserved
    short_two_class = "abcdefghij1234567890"
    assert short_two_class in redact_text(short_two_class)
    # 3-class high-entropy token (>=20 chars) is redacted
    high_ent = "Ab9xK2mPq7Zr4Tv8Wn1Yc5"
    assert high_ent not in redact_text(high_ent)

    # Boundary truncation drops partial trailing token at MAX_SCAN_CHARS
    padded = (" " * (MAX_SCAN_CHARS - 5)) + "AKIAIOSFODNN7EXAMPLE"
    out = redact_text(padded, max_chars=128)
    assert "AKIA" not in out
    assert out.endswith("...[truncated]")

    # Custom redactor works and failures raise AuditSerializationError
    assert redact_text("hello secret", redactor=lambda s: s.replace("secret", "MASK")) == (
        "hello MASK"
    )
    with pytest.raises(AuditSerializationError, match="custom audit redactor failed"):
        redact_text("abc", redactor=lambda _: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(AuditSerializationError, match="must return a string"):
        redact_text("abc", redactor=lambda _: 123)  # type: ignore[arg-type, return-value]


def test_all_decision_types_logged_and_verified(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "audit.jsonl"
    clock = _make_clock()

    with JsonlAuditLogger(log_path, clock=clock) as logger:
        typed_logger: AuditLogger = logger
        assert typed_logger is logger
        assert logger.path == log_path
        assert logger.head_hash == GENESIS_HASH
        assert not logger.closed

        decisions = [
            (Decision(action=Action.ALLOW, rule_id="r-allow", reason="ok"), None),
            (Decision(action=Action.DENY, rule_id="r-deny", reason="blocked"), None),
            (Decision(action=Action.DRY_RUN, rule_id="r-dry", reason="dry"), None),
            (
                Decision(action=Action.REQUIRE_APPROVAL, rule_id="r-approve", reason="needs human"),
                "alice@example.com",
            ),
        ]

        records: list[AuditRecord] = []
        for idx, (decision, approver) in enumerate(decisions):
            rec = logger.record(
                _make_request(tool_name=f"tool_{idx}", arguments={"i": idx}),
                decision,
                approver=approver,
            )
            records.append(rec)

        assert records[0].prev_hash == GENESIS_HASH
        for prev, curr in zip(records[:-1], records[1:], strict=True):
            assert curr.prev_hash == prev.record_hash
        assert logger.head_hash == records[-1].record_hash
        assert records[3].approver == "alice@example.com"

    assert logger.closed
    # Closing again is idempotent
    logger.close()

    report = verify_audit_log(log_path, expected_head_hash=records[-1].record_hash)
    assert report.ok
    assert report.record_count == 4
    assert report.head_hash == records[-1].record_hash
    assert "OK: 4 record(s) verified" in report.summary()
    report.raise_if_invalid()


@pytest.mark.asyncio
async def test_arecord_appends_valid_record(tmp_path: Path) -> None:
    log_path = tmp_path / "async.jsonl"
    with JsonlAuditLogger(log_path, clock=_make_clock()) as logger:
        rec = await logger.arecord(
            _make_request(tool_name="async_tool", arguments={"k": "v"}),
            Decision(action=Action.ALLOW, rule_id="r1"),
            approver="bob",
        )
        assert rec.approver == "bob"
    report = verify_audit_log(log_path)
    assert report.ok
    assert report.record_count == 1


def test_reopen_resumes_hash_chain_both_modes(tmp_path: Path) -> None:
    log_path = tmp_path / "resume.jsonl"
    clock = _make_clock()

    with JsonlAuditLogger(log_path, clock=clock) as logger1:
        r1 = logger1.record(_make_request(tool_name="t1"), Decision(action=Action.ALLOW))

    # Reopen with verify_on_open=True (default)
    with JsonlAuditLogger(log_path, clock=clock, verify_on_open=True) as logger2:
        assert logger2.head_hash == r1.record_hash
        r2 = logger2.record(_make_request(tool_name="t2"), Decision(action=Action.DENY))
        assert r2.prev_hash == r1.record_hash

    # Reopen with verify_on_open=False (fast tail read)
    with JsonlAuditLogger(log_path, clock=clock, verify_on_open=False) as logger3:
        assert logger3.head_hash == r2.record_hash
        r3 = logger3.record(_make_request(tool_name="t3"), Decision(action=Action.DRY_RUN))
        assert r3.prev_hash == r2.record_hash

    report = verify_audit_log(log_path)
    assert report.ok
    assert report.record_count == 3
    assert report.head_hash == r3.record_hash


def test_reopen_empty_file_starts_from_genesis(tmp_path: Path) -> None:
    log_path = tmp_path / "empty.jsonl"
    log_path.write_bytes(b"")

    with JsonlAuditLogger(log_path, verify_on_open=False) as logger:
        assert logger.head_hash == GENESIS_HASH
        rec = logger.record(_make_request(), Decision(action=Action.ALLOW))
        assert rec.prev_hash == GENESIS_HASH

    assert verify_audit_log(log_path).ok


def test_append_validates_chain_and_hash(tmp_path: Path) -> None:
    log_path = tmp_path / "append.jsonl"
    clock = _make_clock()

    with JsonlAuditLogger(log_path, clock=clock) as logger:
        valid = build_audit_record(
            _make_request(),
            Decision(action=Action.ALLOW, rule_id="r1"),
            prev_hash=GENESIS_HASH,
            timestamp=clock(),
        )
        logger.append(valid)
        assert logger.head_hash == valid.record_hash

        # Wrong prev_hash
        bad_prev = build_audit_record(
            _make_request(),
            Decision(action=Action.ALLOW, rule_id="r1"),
            prev_hash=GENESIS_HASH,
            timestamp=clock(),
        )
        with pytest.raises(AuditChainError, match="prev_hash"):
            logger.append(bad_prev)

        # Tampered record_hash
        bad_hash = build_audit_record(
            _make_request(),
            Decision(action=Action.ALLOW, rule_id="r1"),
            prev_hash=valid.record_hash,
            timestamp=clock(),
        ).model_copy(update={"record_hash": "f" * 64})
        with pytest.raises(AuditChainError, match="record_hash"):
            logger.append(bad_hash)

    assert verify_audit_log(log_path).record_count == 1


def test_concurrency_safety_multiple_threads(tmp_path: Path) -> None:
    log_path = tmp_path / "concurrent.jsonl"
    errors: list[BaseException] = []

    with JsonlAuditLogger(log_path) as logger:

        def _worker(worker_id: int) -> None:
            try:
                for i in range(15):
                    logger.record(
                        _make_request(
                            tool_name=f"tool_{worker_id}_{i}",
                            arguments={"w": worker_id, "i": i},
                        ),
                        Decision(action=Action.ALLOW, rule_id="r-conc"),
                    )
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(w,)) for w in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    assert not errors
    report = verify_audit_log(log_path)
    assert report.ok
    assert report.record_count == 60


def test_single_writer_lock_blocks_second_writer(tmp_path: Path) -> None:
    log_path = tmp_path / "locked.jsonl"
    with JsonlAuditLogger(log_path):
        with pytest.raises(AuditLockError, match="held by another writer"):
            JsonlAuditLogger(log_path)


def test_logger_fail_closed_on_open_and_write_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ValueError, match="preview_max_chars"):
        JsonlAuditLogger(tmp_path / "x.jsonl", preview_max_chars=10)
    with pytest.raises(ValueError, match="preview_max_chars"):
        JsonlAuditLogger(tmp_path / "x.jsonl", preview_max_chars=MAX_RECORD_BYTES + 1)

    # Parent is a file, not a directory -> AuditWriteError
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(AuditWriteError, match="cannot create audit log directory"):
        JsonlAuditLogger(blocker / "audit.jsonl")

    # Lock file open failure
    real_open = os.open

    def _fail_lock_open(path: Any, flags: int, mode: int = 0o777) -> int:
        if str(path).endswith(".lock"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", _fail_lock_open)
    with pytest.raises(AuditLockError, match="cannot open audit lock file"):
        JsonlAuditLogger(tmp_path / "lockfail.jsonl")
    monkeypatch.setattr(os, "open", real_open)

    # Log file open failure (after lock acquired)
    def _fail_log_open(path: Any, flags: int, mode: int = 0o777) -> int:
        if str(path).endswith("openfail.jsonl"):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", _fail_log_open)
    with pytest.raises(AuditWriteError, match="cannot open audit log"):
        JsonlAuditLogger(tmp_path / "openfail.jsonl")
    monkeypatch.setattr(os, "open", real_open)

    # Oversized record rejected before writing (even when preview_max_chars is at the ceiling)
    oversized_log = tmp_path / "oversized_record.jsonl"
    with JsonlAuditLogger(oversized_log, preview_max_chars=MAX_RECORD_BYTES) as logger:
        huge_record = build_audit_record(
            _make_request(tool_name="t_big"),
            Decision(action=Action.ALLOW, rule_id="r1"),
            prev_hash=GENESIS_HASH,
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        ).model_copy(update={"redacted_args_preview": "x" * MAX_RECORD_BYTES})
        huge_record = huge_record.model_copy(
            update={"record_hash": compute_record_hash(huge_record)}
        )
        with pytest.raises(AuditSerializationError, match="exceeds maximum size"):
            logger.append(huge_record)
        # Logger remains healthy and log remains empty/valid
        ok_rec = logger.record(_make_request(tool_name="t_ok"), Decision(action=Action.ALLOW))
        assert ok_rec.prev_hash == GENESIS_HASH
    assert verify_audit_log(oversized_log).record_count == 1

    # Directory fsync is invoked for newly created parent dirs and newly created audit log
    synced_dirs: list[Path] = []
    monkeypatch.setattr("agentgate.audit.logger._fsync_dir", synced_dirs.append)
    deep_log = tmp_path / "new_a" / "new_b" / "audit.jsonl"
    with JsonlAuditLogger(deep_log):
        pass
    assert (tmp_path / "new_a" / "new_b") in synced_dirs
    assert (tmp_path / "new_a") in synced_dirs
    assert tmp_path in synced_dirs

    # Failing directory fsync on new file closes fd, releases lock, and raises AuditWriteError
    def _fail_fsync(_: Path) -> None:
        raise OSError(5, "I/O error")

    monkeypatch.setattr("agentgate.audit.logger._fsync_dir", _fail_fsync)
    with pytest.raises(AuditWriteError, match="cannot open audit log"):
        JsonlAuditLogger(tmp_path / "fsync_fail.jsonl")
    monkeypatch.undo()

    # Write to closed logger raises AuditWriteError
    closed_logger = JsonlAuditLogger(tmp_path / "closed.jsonl")
    closed_logger.close()
    with pytest.raises(AuditWriteError, match="closed"):
        closed_logger.record(_make_request(), Decision(action=Action.DENY))


def test_write_failure_disables_logger_and_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "diskfull.jsonl"
    with JsonlAuditLogger(log_path, clock=_make_clock()) as logger:
        r1 = logger.record(_make_request(tool_name="t1"), Decision(action=Action.ALLOW))

        # Simulate partial write followed by OSError
        real_write = os.write
        calls = 0

        def _partial_then_fail(fd: int, data: Any) -> int:
            nonlocal calls
            calls += 1
            if calls == 1:
                return real_write(fd, bytes(data)[:10])
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(os, "write", _partial_then_fail)
        with pytest.raises(AuditWriteError, match="failed to persist"):
            logger.record(_make_request(tool_name="t2"), Decision(action=Action.ALLOW))

        # Logger is now permanently disabled even after write recovers
        monkeypatch.setattr(os, "write", real_write)
        with pytest.raises(AuditWriteError, match="failed state"):
            logger.record(_make_request(tool_name="t3"), Decision(action=Action.ALLOW))

    # Rollback preserved the valid log up to r1
    report = verify_audit_log(log_path)
    assert report.ok
    assert report.record_count == 1
    assert report.head_hash == r1.record_hash


def test_short_zero_write_and_fstat_and_rollback_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. os.fstat failure
    log1 = tmp_path / "fstat.jsonl"
    with JsonlAuditLogger(log1) as logger:
        monkeypatch.setattr(os, "fstat", lambda _: (_ for _ in ()).throw(OSError(5, "I/O error")))
        with pytest.raises(AuditWriteError, match="cannot stat"):
            logger.record(_make_request(), Decision(action=Action.DENY))
    monkeypatch.undo()

    # 2. os.write returning 0 + rollback ftruncate raising OSError
    log2 = tmp_path / "zero.jsonl"
    with JsonlAuditLogger(log2) as logger:
        monkeypatch.setattr(os, "write", lambda _fd, _b: 0)
        monkeypatch.setattr(
            os, "ftruncate", lambda _fd, _s: (_ for _ in ()).throw(OSError(5, "I/O error"))
        )
        with pytest.raises(AuditWriteError, match="failed to persist"):
            logger.record(_make_request(), Decision(action=Action.DENY))
    monkeypatch.undo()


def test_tail_head_validation_errors(tmp_path: Path) -> None:
    # Incomplete final line (no trailing newline)
    p1 = tmp_path / "incomplete.jsonl"
    p1.write_bytes(b'{"a":1}')
    with pytest.raises(AuditChainError, match="incomplete record"):
        JsonlAuditLogger(p1, verify_on_open=False)

    # Oversized last line (> MAX_RECORD_BYTES + tail chunk)
    p2 = tmp_path / "oversized.jsonl"
    p2.write_bytes(b"{" + b"a" * (MAX_RECORD_BYTES + 8192) + b"}\n")
    with pytest.raises(AuditChainError, match="exceeds maximum size"):
        JsonlAuditLogger(p2, verify_on_open=False)

    # Corrupt JSON on last line
    p3 = tmp_path / "corrupt.jsonl"
    p3.write_bytes(b"not-json\n")
    with pytest.raises(AuditChainError, match="is invalid"):
        JsonlAuditLogger(p3, verify_on_open=False)

    # Bad record_hash on last line
    p4 = tmp_path / "badhash.jsonl"
    rec = build_audit_record(
        _make_request(),
        Decision(action=Action.ALLOW),
        prev_hash=GENESIS_HASH,
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
    ).model_copy(update={"record_hash": "e" * 64})
    p4.write_bytes(canonical_record_line(rec))
    with pytest.raises(AuditChainError, match="invalid record_hash"):
        JsonlAuditLogger(p4, verify_on_open=False)


def test_verify_audit_log_edge_cases(tmp_path: Path) -> None:
    # Missing file -> IO_ERROR
    missing = tmp_path / "does_not_exist.jsonl"
    report = verify_audit_log(missing)
    assert not report.ok
    assert report.issues[0].kind is IssueKind.IO_ERROR
    assert "FAILED verification" in report.summary()
    with pytest.raises(AuditVerificationError) as exc_info:
        report.raise_if_invalid()
    assert exc_info.value.report == report

    # Non-ASCII line -> MALFORMED_JSON
    p_non_ascii = tmp_path / "non_ascii.jsonl"
    p_non_ascii.write_bytes("héllo\n".encode())
    r = verify_audit_log(p_non_ascii)
    assert r.issues[0].kind is IssueKind.MALFORMED_JSON

    # Duplicate key -> MALFORMED_JSON
    p_dup = tmp_path / "dup.jsonl"
    p_dup.write_bytes(b'{"a":1,"a":2}\n')
    r = verify_audit_log(p_dup)
    assert r.issues[0].kind is IssueKind.MALFORMED_JSON

    # Non-finite constant (NaN) -> MALFORMED_JSON
    p_nan = tmp_path / "nan.jsonl"
    p_nan.write_bytes(b'{"a":NaN}\n')
    r = verify_audit_log(p_nan)
    assert r.issues[0].kind is IssueKind.MALFORMED_JSON

    # Non-object JSON -> INVALID_RECORD
    p_list = tmp_path / "list.jsonl"
    p_list.write_bytes(b"[1,2,3]\n")
    r = verify_audit_log(p_list)
    assert r.issues[0].kind is IssueKind.INVALID_RECORD

    # Oversized record -> INVALID_RECORD
    p_big = tmp_path / "big.jsonl"
    p_big.write_bytes(b"{" + b" " * (MAX_RECORD_BYTES + 10) + b"}\n")
    r = verify_audit_log(p_big)
    assert r.issues[0].kind is IssueKind.INVALID_RECORD

    # Schema error -> INVALID_RECORD
    p_schema = tmp_path / "schema.jsonl"
    p_schema.write_bytes(b'{"unexpected":true}\n')
    r = verify_audit_log(p_schema)
    assert r.issues[0].kind is IssueKind.INVALID_RECORD

    # Non-canonical formatting (extra whitespace) -> NON_CANONICAL
    rec = build_audit_record(
        _make_request(),
        Decision(action=Action.ALLOW),
        prev_hash=GENESIS_HASH,
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
    )
    obj = json.loads(canonical_record_line(rec).decode("ascii"))
    p_non_canon = tmp_path / "non_canon.jsonl"
    p_non_canon.write_text(json.dumps(obj, indent=None) + "\n", encoding="ascii")
    r = verify_audit_log(p_non_canon)
    assert r.issues[0].kind is IssueKind.NON_CANONICAL
    assert compute_record_hash(rec) == rec.record_hash
