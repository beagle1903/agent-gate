"""Unit tests for the async interactive CLI human-in-the-loop approval gate."""

from __future__ import annotations

import asyncio
import io
import math
import threading
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agentgate.approval import (
    ApprovalOutcome,
    ApprovalProvider,
    ApprovalResult,
    CLIApprovalConfig,
    CLIApprovalProvider,
    format_approval_prompt,
    parse_approval_response,
    resolve_operator_id,
)
from agentgate.audit import JsonlAuditLogger, verify_audit_log
from agentgate.types import Action, Decision, ToolRequest


def _make_request(**overrides: Any) -> ToolRequest:
    base: dict[str, Any] = {
        "tool_name": "k8s_delete_pod",
        "arguments": {"namespace": "prod", "pod": "payments-api-1"},
        "session_id": "sess-001",
        "agent_id": "agent-001",
    }
    base.update(overrides)
    return ToolRequest(**base)


def _make_decision(**overrides: Any) -> Decision:
    base: dict[str, Any] = {
        "action": Action.REQUIRE_APPROVAL,
        "rule_id": "approve-destructive-k8s",
        "reason": "Production Kubernetes mutations require human approval.",
    }
    base.update(overrides)
    return Decision(**base)


class _SlowAsyncReader:
    """Async reader that blocks until released or cancelled."""

    def __init__(self, response: str | bytes = "yes\n") -> None:
        self.release = asyncio.Event()
        self.started = asyncio.Event()
        self._response = response

    async def readline(self) -> str | bytes:
        self.started.set()
        await self.release.wait()
        return self._response


class _BlockingSyncReader:
    """Sync reader that blocks on a threading.Event until released."""

    def __init__(self, response: str = "yes\n") -> None:
        self.release = threading.Event()
        self.started = threading.Event()
        self._response = response

    def readline(self, size: int = -1) -> str:
        del size
        self.started.set()
        self.release.wait(timeout=5.0)
        return self._response


class _NoSizeArgSyncReader:
    """Sync reader whose readline() does not accept a size argument."""

    def __init__(self, response: str) -> None:
        self._response = response

    def readline(self) -> str:
        return self._response


class _AwaitableReturningReader:
    """Reader whose regular readline() method returns a coroutine/awaitable."""

    def __init__(self, response: str) -> None:
        self._response = response

    def readline(self, size: int = -1) -> Any:
        del size

        async def _inner() -> str:
            return self._response

        return _inner()


# ---------------------------------------------------------------------------
# Models & configuration
# ---------------------------------------------------------------------------


def test_approval_result_defaults_fail_closed_and_normalizes_utc() -> None:
    default = ApprovalResult()
    assert default.outcome is ApprovalOutcome.DENIED
    assert default.approver is None
    assert default.responded_at.tzinfo is UTC

    plus_two = timezone(timedelta(hours=2))
    dt = datetime(2026, 1, 1, 14, 0, 0, tzinfo=plus_two)
    result = ApprovalResult(
        outcome=ApprovalOutcome.APPROVED,
        approver="alice",
        responded_at=dt,
        reason="Approved by operator.",
    )
    assert result.responded_at == datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def test_approval_result_rejects_naive_timestamp_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        ApprovalResult(responded_at=datetime(2026, 1, 1, 12, 0, 0))

    with pytest.raises(ValidationError):
        ApprovalResult.model_validate({"outcome": "approved", "unexpected": True})


def test_cli_approval_config_validation() -> None:
    cfg = CLIApprovalConfig()
    assert cfg.default_timeout_seconds == 60.0
    assert cfg.use_tty is False

    with pytest.raises(ValidationError):
        CLIApprovalConfig(default_timeout_seconds=0.0)

    with pytest.raises(ValidationError):
        CLIApprovalConfig(default_timeout_seconds=float("inf"))

    with pytest.raises(ValidationError):
        CLIApprovalConfig.model_validate({"extra_field": 1})


# ---------------------------------------------------------------------------
# Response parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    ["y", "Y", "yes", "YES", "Yes", "  y \r\n", "\tyes\n", b"y\n", b"  YES \r\n"],
)
def test_parse_approval_response_explicit_affirmative(raw: str | bytes) -> None:
    outcome, reason = parse_approval_response(raw)
    assert outcome is ApprovalOutcome.APPROVED
    assert "Approved" in reason


@pytest.mark.parametrize(
    "raw",
    ["n", "N", "no", "NO", "  n\n", b"no\r\n"],
)
def test_parse_approval_response_explicit_denial(raw: str | bytes) -> None:
    outcome, reason = parse_approval_response(raw)
    assert outcome is ApprovalOutcome.DENIED
    assert "Denied" in reason


@pytest.mark.parametrize(
    "raw",
    [
        "",
        b"",
        "\n",
        "\r\n",
        "   \t\n",
        b"   \n",
        "ok\n",
        "true\n",
        "1\n",
        "allow\n",
        "approve\n",
        "yes please\n",
        "y1\n",
        "yep\n",
        "y\x00\n",
        "\x1b[32my\n",
        "\uff59\n",  # fullwidth 'y'
        "\u0443\n",  # Cyrillic 'у'
        "\u0443\u0435s\n",
        b"\xff\xfe\n",  # invalid UTF-8
        "y" * 300 + "\n",
        b"y" * 300 + b"\n",
    ],
)
def test_parse_approval_response_malformed_empty_eof_fails_closed(raw: str | bytes) -> None:
    outcome, _ = parse_approval_response(raw, max_response_bytes=256)
    assert outcome is ApprovalOutcome.DENIED


def test_parse_approval_response_rejects_non_string_type() -> None:
    outcome, reason = parse_approval_response(123)  # type: ignore[arg-type]
    assert outcome is ApprovalOutcome.DENIED
    assert "malformed" in reason.lower()


# ---------------------------------------------------------------------------
# Operator ID resolution
# ---------------------------------------------------------------------------


def test_resolve_operator_id_precedence_and_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGATE_OPERATOR", "env-op")
    assert resolve_operator_id("explicit-op") == "explicit-op"
    assert resolve_operator_id() == "env-op"

    monkeypatch.delenv("AGENTGATE_OPERATOR", raising=False)
    monkeypatch.setattr("agentgate.approval.cli.getpass.getuser", lambda: "os-alice")
    assert resolve_operator_id() == "os-alice"

    def _fail_getuser() -> str:
        raise OSError("no passwd entry")

    monkeypatch.setattr("agentgate.approval.cli.getpass.getuser", _fail_getuser)
    monkeypatch.setenv("USER", "env-bob")
    monkeypatch.delenv("USERNAME", raising=False)
    assert resolve_operator_id() == "env-bob"

    monkeypatch.delenv("USER", raising=False)
    monkeypatch.setenv("USERNAME", "win-carol")
    assert resolve_operator_id() == "win-carol"

    monkeypatch.delenv("USERNAME", raising=False)
    assert resolve_operator_id() == "unknown-operator"


def test_resolve_operator_id_rejects_blank_explicit() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        resolve_operator_id("   \n\t ")

    with pytest.raises(ValueError, match="non-empty"):
        resolve_operator_id("\x1b[31m")


# ---------------------------------------------------------------------------
# Prompt formatting & redaction
# ---------------------------------------------------------------------------


def test_format_approval_prompt_contains_all_fields_and_redacts_secrets() -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    fake_pw = "super-secret-db-password-999"
    request = _make_request(
        arguments={
            "namespace": "prod",
            "password": fake_pw,
            "note": f"using {fake_aws} and {fake_gh}",
            "url": f"https://admin:{fake_pw}@db.internal/prod",
        }
    )
    decision = _make_decision(
        reason=f"Production change with leaked token {fake_gh}",
    )

    prompt = format_approval_prompt(request, decision, timeout_seconds=30.0)

    assert "k8s_delete_pod" in prompt
    assert "sess-001" in prompt
    assert "agent-001" in prompt
    assert "approve-destructive-k8s" in prompt
    assert "30s" in prompt
    assert "Approve this tool call? [y/N]: " in prompt
    assert fake_aws not in prompt
    assert fake_gh not in prompt
    assert fake_pw not in prompt
    assert "[REDACTED:" in prompt


def test_format_approval_prompt_handles_none_rule_id_and_long_fields() -> None:
    request = _make_request(session_id="s" * 5000)
    decision = _make_decision(rule_id=None)
    cfg = CLIApprovalConfig(max_field_chars=64)

    prompt = format_approval_prompt(request, decision, timeout_seconds=15.0, config=cfg)

    assert "Matched Rule ID: <none>" in prompt
    assert "...[truncated]" in prompt


# ---------------------------------------------------------------------------
# Async CLIApprovalProvider flows
# ---------------------------------------------------------------------------


async def test_cli_approval_provider_conforms_to_protocol_and_approves() -> None:
    in_stream = io.StringIO("y\n")
    out_stream = io.StringIO()
    provider: ApprovalProvider = CLIApprovalProvider(
        input_stream=in_stream,
        output_stream=out_stream,
        operator_id="alice@ops",
    )

    outcome = await provider.request_approval(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert outcome is ApprovalOutcome.APPROVED
    assert isinstance(provider, CLIApprovalProvider)
    assert provider.operator_id == "alice@ops"
    assert provider.last_result is not None
    assert provider.last_result.outcome is ApprovalOutcome.APPROVED
    assert provider.last_result.approver == "alice@ops"
    rendered = out_stream.getvalue()
    assert "k8s_delete_pod" in rendered
    assert "approve-destructive-k8s" in rendered


async def test_cli_approval_provider_explicit_deny() -> None:
    in_stream = io.StringIO("no\n")
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=in_stream,
        output_stream=out_stream,
        operator_id="bob@ops",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver == "bob@ops"
    assert "Denied" in result.reason


@pytest.mark.parametrize("raw_input", ["\n", "maybe\n", "yes please\n", "ok\n"])
async def test_cli_approval_provider_empty_and_malformed_inputs_deny(raw_input: str) -> None:
    in_stream = io.StringIO(raw_input)
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=in_stream,
        output_stream=out_stream,
        operator_id="carol@ops",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver == "carol@ops"


async def test_cli_approval_provider_eof_fails_closed_without_approver() -> None:
    in_stream = io.StringIO("")
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=in_stream,
        output_stream=out_stream,
        operator_id="alice@ops",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None
    assert "EOF" in result.reason


async def test_cli_approval_provider_closed_stdin_fails_closed() -> None:
    in_stream = io.StringIO("yes\n")
    in_stream.close()
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=in_stream,
        output_stream=out_stream,
        operator_id="alice@ops",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None


async def test_cli_approval_provider_timeout_async_reader() -> None:
    slow = _SlowAsyncReader()
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=slow,
        output_stream=out_stream,
        operator_id="alice@ops",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=0.05,
    )

    assert result.outcome is ApprovalOutcome.TIMEOUT
    assert result.approver is None
    assert "timed out" in out_stream.getvalue().lower()


async def test_cli_approval_provider_timeout_blocking_sync_reader() -> None:
    blocker = _BlockingSyncReader()
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=blocker,
        output_stream=out_stream,
        operator_id="alice@ops",
    )

    try:
        result = await provider.request_approval_result(
            _make_request(),
            _make_decision(),
            timeout_seconds=0.05,
        )
        assert result.outcome is ApprovalOutcome.TIMEOUT
        assert result.approver is None
    finally:
        blocker.release.set()


async def test_cli_approval_provider_supports_asyncio_stream_reader() -> None:
    reader = asyncio.StreamReader()
    reader.feed_data(b"YES\n")
    reader.feed_eof()
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=reader,
        output_stream=out_stream,
        operator_id="stream-op",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.APPROVED
    assert result.approver == "stream-op"


async def test_cli_approval_provider_supports_custom_sync_and_awaitable_readers() -> None:
    out_a = io.StringIO()
    provider_a = CLIApprovalProvider(
        input_stream=_NoSizeArgSyncReader("yes\n"),
        output_stream=out_a,
        operator_id="op-a",
    )
    assert (
        await provider_a.request_approval(_make_request(), _make_decision(), timeout_seconds=2.0)
        is ApprovalOutcome.APPROVED
    )

    out_b = io.StringIO()
    provider_b = CLIApprovalProvider(
        input_stream=_AwaitableReturningReader("y\n"),
        output_stream=out_b,
        operator_id="op-b",
    )
    assert (
        await provider_b.request_approval(_make_request(), _make_decision(), timeout_seconds=2.0)
        is ApprovalOutcome.APPROVED
    )


async def test_cli_approval_provider_uses_default_timeout_when_omitted() -> None:
    cfg = CLIApprovalConfig(default_timeout_seconds=0.05)
    provider = CLIApprovalProvider(
        input_stream=_SlowAsyncReader(),
        output_stream=io.StringIO(),
        operator_id="op-default",
        config=cfg,
    )
    assert provider.config == cfg

    outcome = await provider.request_approval(_make_request(), _make_decision())
    assert outcome is ApprovalOutcome.TIMEOUT


@pytest.mark.parametrize("bad_timeout", [0.0, -5.0])
async def test_cli_approval_provider_non_positive_timeout_returns_timeout(
    bad_timeout: float,
) -> None:
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=out_stream,
        operator_id="alice",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=bad_timeout,
    )

    assert result.outcome is ApprovalOutcome.TIMEOUT
    assert result.approver is None
    assert out_stream.getvalue() == ""


@pytest.mark.parametrize("bad_timeout", [math.nan, math.inf, -math.inf, True, "10"])
async def test_cli_approval_provider_invalid_timeout_fails_closed(bad_timeout: Any) -> None:
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=out_stream,
        operator_id="alice",
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=bad_timeout,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None
    assert out_stream.getvalue() == ""


async def test_cli_approval_provider_writes_only_to_stderr_by_default(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("yes\n"))
    provider = CLIApprovalProvider(operator_id="stderr-op")

    outcome = await provider.request_approval(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )
    captured = capsys.readouterr()

    assert outcome is ApprovalOutcome.APPROVED
    assert captured.out == ""
    assert "k8s_delete_pod" in captured.err
    assert "Approve this tool call? [y/N]: " in captured.err


async def test_cli_approval_provider_use_tty_opens_and_closes_handles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tty_in = io.StringIO("yes\n")
    tty_out = io.StringIO()
    monkeypatch.setattr("agentgate.approval.cli._open_tty_streams", lambda: (tty_in, tty_out))

    provider = CLIApprovalProvider(
        operator_id="tty-op",
        config=CLIApprovalConfig(use_tty=True),
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.APPROVED
    assert result.approver == "tty-op"
    assert tty_in.closed
    assert tty_out.closed


async def test_cli_approval_provider_use_tty_unavailable_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _no_tty() -> tuple[io.TextIOBase, io.TextIOBase]:
        raise OSError("no controlling terminal")

    monkeypatch.setattr("agentgate.approval.cli._open_tty_streams", _no_tty)
    provider = CLIApprovalProvider(
        operator_id="tty-op",
        config=CLIApprovalConfig(use_tty=True),
    )

    result = await provider.request_approval_result(
        _make_request(),
        _make_decision(),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None


async def test_cli_approval_provider_use_tty_partial_override_closes_unused_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tty_in_1 = io.StringIO("no\n")
    tty_out_1 = io.StringIO()
    monkeypatch.setattr("agentgate.approval.cli._open_tty_streams", lambda: (tty_in_1, tty_out_1))
    provider_1 = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        operator_id="tty-op",
        config=CLIApprovalConfig(use_tty=True),
    )
    res_1 = await provider_1.request_approval_result(_make_request(), _make_decision())
    assert res_1.outcome is ApprovalOutcome.APPROVED
    assert tty_in_1.closed
    assert tty_out_1.closed

    tty_in_2 = io.StringIO("yes\n")
    tty_out_2 = io.StringIO()
    monkeypatch.setattr("agentgate.approval.cli._open_tty_streams", lambda: (tty_in_2, tty_out_2))
    explicit_out = io.StringIO()
    provider_2 = CLIApprovalProvider(
        output_stream=explicit_out,
        operator_id="tty-op",
        config=CLIApprovalConfig(use_tty=True),
    )
    res_2 = await provider_2.request_approval_result(_make_request(), _make_decision())
    assert res_2.outcome is ApprovalOutcome.APPROVED
    assert tty_in_2.closed
    assert tty_out_2.closed
    assert "k8s_delete_pod" in explicit_out.getvalue()


async def test_cli_approval_provider_bytes_stream_and_invalid_readers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Sync binary stream approval and oversized EOF drain.
    p_bytes = CLIApprovalProvider(
        input_stream=io.BytesIO(b"yes\n"),
        output_stream=io.StringIO(),
        operator_id="bin-op",
    )
    assert (
        await p_bytes.request_approval(_make_request(), _make_decision(), timeout_seconds=5.0)
        is ApprovalOutcome.APPROVED
    )

    p_oversized_eof = CLIApprovalProvider(
        input_stream=io.BytesIO(b"X" * 128),
        output_stream=io.StringIO(),
        operator_id="bin-op",
        config=CLIApprovalConfig(max_response_bytes=32),
    )
    assert (
        await p_oversized_eof.request_approval(
            _make_request(), _make_decision(), timeout_seconds=5.0
        )
        is ApprovalOutcome.DENIED
    )

    # Missing sys.stdin fails closed.
    monkeypatch.setattr("sys.stdin", None)
    p_no_stdin = CLIApprovalProvider(output_stream=io.StringIO(), operator_id="op")
    assert (
        await p_no_stdin.request_approval(_make_request(), _make_decision(), timeout_seconds=2.0)
        is ApprovalOutcome.DENIED
    )

    # Input stream without readline(), sync non-str return, and awaitable non-str return.
    class _SyncBadReturn:
        def readline(self, size: int = -1) -> Any:
            del size
            return 999

    class _AwaitableBadReturn:
        def readline(self, size: int = -1) -> Any:
            del size

            async def _inner() -> Any:
                return None

            return _inner()

    for bad_stream in (object(), _SyncBadReturn(), _AwaitableBadReturn()):
        provider = CLIApprovalProvider(
            input_stream=bad_stream,  # type: ignore[arg-type]
            output_stream=io.StringIO(),
            operator_id="op",
        )
        res = await provider.request_approval_result(
            _make_request(),
            _make_decision(),
            timeout_seconds=2.0,
        )
        assert res.outcome is ApprovalOutcome.DENIED
        assert res.approver is None


async def test_cli_approval_result_integrates_with_jsonl_audit_logger(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    request = _make_request()
    decision = _make_decision()
    provider = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=io.StringIO(),
        operator_id="secops-lead",
    )

    result = await provider.request_approval_result(request, decision, timeout_seconds=5.0)
    assert result.outcome is ApprovalOutcome.APPROVED
    assert result.approver == "secops-lead"

    with JsonlAuditLogger(log_path) as logger:
        record = logger.record(request, decision, approver=result.approver)

    assert record.approver == "secops-lead"
    report = verify_audit_log(log_path, expected_head_hash=record.record_hash)
    report.raise_if_invalid()
