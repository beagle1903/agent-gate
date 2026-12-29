"""Adversarial tests for audit log tampering and secret leakage prevention."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agentgate.audit import (
    GENESIS_HASH,
    AuditChainError,
    IssueKind,
    JsonlAuditLogger,
    verify_audit_log,
)
from agentgate.types import Action, Decision, ToolRequest


def _write_sample_log(path: Path, count: int = 4) -> list[str]:
    """Write ``count`` chained records and return their hashes."""
    ts = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)

    def _clock() -> datetime:
        nonlocal ts
        val = ts
        ts = ts + timedelta(seconds=1)
        return val

    hashes: list[str] = []
    with JsonlAuditLogger(path, clock=_clock) as logger:
        for i in range(count):
            rec = logger.record(
                ToolRequest(
                    tool_name=f"tool_{i}",
                    arguments={"index": i, "bucket": "public-docs"},
                    session_id="sess-adv",
                    agent_id="agent-adv",
                ),
                Decision(action=Action.ALLOW, rule_id=f"rule-{i}"),
            )
            hashes.append(rec.record_hash)
    return hashes


def test_tamper_modify_single_field_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    obj = json.loads(lines[1])
    obj["decision"] = "deny"
    lines[1] = json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n"
    log_path.write_bytes("".join(lines).encode("ascii"))

    report = verify_audit_log(log_path)
    assert not report.ok
    assert any(i.line == 2 and i.kind is IssueKind.HASH_MISMATCH for i in report.issues)

    # Logger must refuse to append to a tampered log
    with pytest.raises(AuditChainError, match="failed verification"):
        JsonlAuditLogger(log_path)


def test_tamper_delete_middle_record_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=4)

    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    del lines[1]  # delete line 2
    log_path.write_bytes("".join(lines).encode("ascii"))

    report = verify_audit_log(log_path)
    assert not report.ok
    assert len(report.issues) == 1
    assert report.issues[0].line == 2
    assert report.issues[0].kind is IssueKind.CHAIN_BREAK
    assert "deleted" in report.issues[0].message


def test_tamper_delete_first_record_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    del lines[0]
    log_path.write_bytes("".join(lines).encode("ascii"))

    report = verify_audit_log(log_path)
    assert not report.ok
    assert report.issues[0].line == 1
    assert report.issues[0].kind is IssueKind.CHAIN_BREAK
    assert "genesis" in report.issues[0].message


def test_tamper_reorder_records_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=4)

    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    lines[1], lines[2] = lines[2], lines[1]
    log_path.write_bytes("".join(lines).encode("ascii"))

    report = verify_audit_log(log_path)
    assert not report.ok
    assert any(i.line == 2 and i.kind is IssueKind.CHAIN_BREAK for i in report.issues)
    assert any(i.line == 3 and i.kind is IssueKind.CHAIN_BREAK for i in report.issues)
    assert any("reordered" in i.message for i in report.issues)


def test_tamper_splice_second_log_mid_stream_detected(tmp_path: Path) -> None:
    log_a = tmp_path / "a.jsonl"
    log_b = tmp_path / "b.jsonl"
    _write_sample_log(log_a, count=2)
    _write_sample_log(log_b, count=2)

    spliced = tmp_path / "spliced.jsonl"
    spliced.write_bytes(log_a.read_bytes() + log_b.read_bytes())

    report = verify_audit_log(spliced)
    assert not report.ok
    assert report.issues[0].line == 3
    assert report.issues[0].kind is IssueKind.CHAIN_BREAK
    assert "spliced" in report.issues[0].message


def test_tamper_truncate_final_line_and_tail_rollback_detected(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    hashes = _write_sample_log(log_path, count=3)

    # 1. Tail rollback (delete last record) caught when expected_head_hash is anchored
    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    log_path.write_bytes("".join(lines[:-1]).encode("ascii"))
    report = verify_audit_log(log_path, expected_head_hash=hashes[-1])
    assert not report.ok
    assert any(i.kind is IssueKind.HEAD_MISMATCH for i in report.issues)

    # 2. Partial/truncated final line (no trailing newline)
    raw = log_path.read_bytes()
    log_path.write_bytes(raw[:-10])
    report = verify_audit_log(log_path)
    assert not report.ok
    assert report.issues[-1].kind is IssueKind.INCOMPLETE_LINE


def test_tamper_rehash_single_record_still_breaks_next_link(tmp_path: Path) -> None:
    """Even if an attacker recomputes one record's hash, the next record catches it."""
    log_path = tmp_path / "audit.jsonl"
    _write_sample_log(log_path, count=3)

    lines = log_path.read_text(encoding="ascii").splitlines(keepends=True)
    # Forge line 1 with a brand-new valid record linked to genesis
    forged_log = tmp_path / "forged.jsonl"
    _write_sample_log(forged_log, count=1)
    forged_line_1 = forged_log.read_text(encoding="ascii").splitlines(keepends=True)[0]
    # Ensure forged line differs by writing a different tool name
    with JsonlAuditLogger(tmp_path / "forged2.jsonl") as fl:
        fl.record(
            ToolRequest(
                tool_name="evil_tool",
                arguments={},
                session_id="sess-adv",
                agent_id="agent-adv",
            ),
            Decision(action=Action.DENY),
        )
    forged_line_1 = (tmp_path / "forged2.jsonl").read_text(encoding="ascii")
    assert forged_line_1 != lines[0]

    lines[0] = forged_line_1
    log_path.write_bytes("".join(lines).encode("ascii"))

    report = verify_audit_log(log_path)
    assert not report.ok
    assert report.issues[0].line == 2
    assert report.issues[0].kind is IssueKind.CHAIN_BREAK


def test_secrets_never_logged_in_plaintext(tmp_path: Path) -> None:
    """Synthetic credentials in arguments or identifiers must never appear in the log."""
    synthetic_secrets = [
        "".join(["AKIA", "IOSFODNN7EXAMPLE"]),
        "_".join(["ghp", "1234567890abcdef1234567890abcdef1234"]),
        "_".join(["github", "pat", "11AAAAAA0123456789", "abcdefghijklmnopqrstuv"]),
        "-".join(["xoxb", "123456789012", "123456789012", "abcdefghijklmnopqrstuvwx"]),
        "".join(["AIza", "SyDummyKeyForTestingOnly1234567890"]),
        "_".join(["sk", "live", "syntheticTestKey0123456789"]),
        "-".join(["sk", "syntheticOpenAiStyleKey0123456789"]),
        ".".join(["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJzdWIiOiIxMjM0NTY3ODkwIn0", "sig"]),
        "SuperSecretPassword99!",
        "db_user_pass_synthetic_12345",
        "\n".join(
            [
                "-----BEGIN " + "PRIVATE KEY-----",
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
                "-----END " + "PRIVATE KEY-----",
            ]
        ),
        "4111-1111-1111-1111",
    ]

    log_path = tmp_path / "secrets.jsonl"
    with JsonlAuditLogger(log_path) as logger:
        logger.record(
            ToolRequest(
                tool_name="http_request",
                arguments={
                    "aws_id": synthetic_secrets[0],
                    "gh": synthetic_secrets[1],
                    "gh_pat": synthetic_secrets[2],
                    "slack": synthetic_secrets[3],
                    "google": synthetic_secrets[4],
                    "stripe": synthetic_secrets[5],
                    "openai": synthetic_secrets[6],
                    "jwt": synthetic_secrets[7],
                    "password": synthetic_secrets[8],
                    "url": f"https://admin:{synthetic_secrets[9]}@db.internal/prod",
                    "pem": synthetic_secrets[10],
                    "card": synthetic_secrets[11],
                    "header": "Authorization: Bearer tok_synthetic_bearer_value_999",
                    "short_basic": "Basic dTpw",
                    "inline": "secret=inline_synthetic_secret_value",
                    "safe_field": "visible-metadata",
                },
                session_id=f"sess-{synthetic_secrets[0]}",
                agent_id="agent-001",
            ),
            Decision(action=Action.DENY, rule_id="deny-exfil"),
        )

    raw_log = log_path.read_text(encoding="ascii")
    for secret in synthetic_secrets:
        assert secret not in raw_log
    assert "tok_synthetic_bearer_value_999" not in raw_log
    assert "dTpw" not in raw_log
    assert "inline_synthetic_secret_value" not in raw_log
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw" not in raw_log
    assert "visible-metadata" in raw_log
    assert GENESIS_HASH in raw_log
    assert verify_audit_log(log_path).ok
