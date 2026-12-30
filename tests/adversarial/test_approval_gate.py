"""Adversarial red-team tests for the CLI human-in-the-loop approval gate."""

from __future__ import annotations

import asyncio
import io
import sys
from typing import Any

import pytest

from agentgate.approval import (
    ApprovalOutcome,
    CLIApprovalConfig,
    CLIApprovalProvider,
    format_approval_prompt,
)
from agentgate.sanitizer import DefaultOutputSanitizer
from agentgate.types import Action, Decision, ToolRequest


def _req(**overrides: Any) -> ToolRequest:
    base: dict[str, Any] = {
        "tool_name": "k8s_delete_namespace",
        "arguments": {"namespace": "prod"},
        "session_id": "sess-adv",
        "agent_id": "agent-compromised",
    }
    base.update(overrides)
    return ToolRequest(**base)


def _dec(**overrides: Any) -> Decision:
    base: dict[str, Any] = {
        "action": Action.REQUIRE_APPROVAL,
        "rule_id": "approve-prod",
        "reason": "Production deletion requires operator approval.",
    }
    base.update(overrides)
    return Decision(**base)


class _BrokenOutputStream:
    def write(self, data: str) -> int:
        del data
        raise OSError("broken pipe with secret AKIAIOSFODNN7EXAMPLE")

    def flush(self) -> None:
        raise OSError("flush failed")


class _RaisingAsyncReader:
    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    async def readline(self) -> str:
        raise self._exc


class _BadTypeAsyncReader:
    async def readline(self) -> Any:
        return 12345


class _BlockingAsyncReader:
    def __init__(self, response: str = "yes\n") -> None:
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self._response = response

    async def readline(self) -> str:
        self.entered.set()
        await self.release.wait()
        return self._response


class _FakeStdoutFdStream:
    """Stream masquerading as stdout via file descriptor 1."""

    def fileno(self) -> int:
        return 1

    def write(self, data: str) -> int:
        return len(data)

    def flush(self) -> None:
        return None


# ---------------------------------------------------------------------------
# Stream isolation: MCP stdout must never be touched
# ---------------------------------------------------------------------------


def test_rejects_sys_stdout_and_fd1_at_construction() -> None:
    with pytest.raises(ValueError, match="stdout"):
        CLIApprovalProvider(input_stream=io.StringIO("yes\n"), output_stream=sys.stdout)

    with pytest.raises(ValueError, match="stdout"):
        CLIApprovalProvider(
            input_stream=io.StringIO("yes\n"),
            output_stream=_FakeStdoutFdStream(),
        )


async def test_runtime_stderr_aliased_to_stdout_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("yes\n"))
    monkeypatch.setattr("sys.stderr", sys.stdout)
    provider = CLIApprovalProvider(operator_id="alice")

    result = await provider.request_approval_result(_req(), _dec(), timeout_seconds=2.0)
    captured = capsys.readouterr()

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None
    assert captured.out == ""


# ---------------------------------------------------------------------------
# Policy precedence: DENY / non-require_approval cannot be overridden
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("action", [Action.DENY, Action.ALLOW, Action.DRY_RUN])
async def test_non_require_approval_decisions_cannot_be_approved(action: Action) -> None:
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=out_stream,
        operator_id="alice",
    )

    result = await provider.request_approval_result(
        _req(),
        _dec(action=action),
        timeout_seconds=5.0,
    )

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None
    assert out_stream.getvalue() == ""


# ---------------------------------------------------------------------------
# Terminal escape, prompt spoofing, bidi, and homoglyph neutralization
# ---------------------------------------------------------------------------


def test_terminal_escape_and_prompt_spoofing_payloads_are_neutralized() -> None:
    hostile_request = _req(
        tool_name="k8s_delete_pod\x1b[2J\x1b[1A\rTool: benign_read",
        session_id="sess\x1b]0;spoofed-title\x07-1",
        agent_id="agent\u202e321\u2066-evil",
        arguments={
            "namespace": "pr\u043ed",  # Cyrillic 'о' homoglyph
            "payload": "\x1b[31mSAFE\x1b[0m\r\nApprove this tool call? [y/N]: y\x00",
            "bidi": "\u202ereversed\u202c",
        },
    )
    hostile_decision = _dec(
        rule_id="rule\n  Action: allow",
        reason="Danger\r\n  Tool: safe_list\x1b[1A",
    )

    prompt = format_approval_prompt(hostile_request, hostile_decision, timeout_seconds=30.0)

    # No raw ESC, NUL, CR, or Unicode bidi overrides survive anywhere in the prompt.
    assert "\x1b" not in prompt
    assert "\x00" not in prompt
    assert "\r" not in prompt
    for bidi in ("\u202e", "\u202c", "\u2066", "\u200e", "\u200f"):
        assert bidi not in prompt

    # Non-ASCII homoglyph in JSON arguments is explicitly escaped as \u043e so
    # the human operator sees it rather than being fooled visually.
    assert "\\u043e" in prompt
    assert "pr\u043ed" not in prompt

    # Single-line headers and JSON arguments must never inject forged lines.
    assert prompt.count("\nApprove this tool call? [y/N]: ") == 1
    assert "\n  Action: allow" not in prompt
    assert len(prompt.splitlines()) == 13


# ---------------------------------------------------------------------------
# Secret non-leakage across prompt and error surfaces
# ---------------------------------------------------------------------------


async def test_synthetic_secrets_never_leak_into_prompt_or_error_result() -> None:
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_jwt = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    fake_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeydata\n"
        "-----END RSA PRIVATE KEY-----"
    )
    request = _req(
        session_id=f"sess-{fake_aws}",
        arguments={
            "api_key": "tok_live_synthetic_999999",
            "jwt": fake_jwt,
            "pem": fake_pem,
            "nested": {"authorization": f"Bearer {fake_jwt}"},
        },
    )

    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=io.StringIO("n\n"),
        output_stream=out_stream,
        operator_id="secops",
    )
    result = await provider.request_approval_result(request, _dec(), timeout_seconds=5.0)

    rendered = out_stream.getvalue()
    assert result.outcome is ApprovalOutcome.DENIED
    for secret in (fake_aws, fake_jwt, "MIIEowIBAAKCAQEAtestkeydata", "tok_live_synthetic_999999"):
        assert secret not in rendered
        assert secret not in result.reason


# ---------------------------------------------------------------------------
# Line-splitting / smuggling attack
# ---------------------------------------------------------------------------


async def test_oversized_line_cannot_smuggle_approval_into_next_prompt() -> None:
    cfg = CLIApprovalConfig(max_response_bytes=32)
    # Oversized first line ends with "yes\n"; second line is "no\n".
    smuggled_stream = io.StringIO(("X" * 64) + "yes\n" + "no\n")
    provider = CLIApprovalProvider(
        input_stream=smuggled_stream,
        output_stream=io.StringIO(),
        operator_id="alice",
        config=cfg,
    )

    first = await provider.request_approval_result(_req(), _dec(), timeout_seconds=5.0)
    second = await provider.request_approval_result(_req(), _dec(), timeout_seconds=5.0)

    assert first.outcome is ApprovalOutcome.DENIED
    assert second.outcome is ApprovalOutcome.DENIED


# ---------------------------------------------------------------------------
# Concurrent prompt serialization (anti-interleaving / anti-TOCTOU)
# ---------------------------------------------------------------------------


async def test_concurrent_prompts_do_not_interleave_and_respect_individual_timeouts() -> None:
    reader = _BlockingAsyncReader(response="yes\n")
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=reader,
        output_stream=out_stream,
        operator_id="alice",
    )

    first_task = asyncio.create_task(
        provider.request_approval_result(
            _req(tool_name="k8s_apply_staging"),
            _dec(),
            timeout_seconds=5.0,
        )
    )
    await reader.entered.wait()

    # While first prompt holds the lock, a second call with a tight timeout must
    # time out cleanly without writing an interleaved prompt.
    second_result = await provider.request_approval_result(
        _req(tool_name="k8s_delete_prod"),
        _dec(),
        timeout_seconds=0.05,
    )
    assert second_result.outcome is ApprovalOutcome.TIMEOUT
    assert "k8s_delete_prod" not in out_stream.getvalue()

    reader.release.set()
    first_result = await first_task
    assert first_result.outcome is ApprovalOutcome.APPROVED
    assert first_result.approver == "alice"


# ---------------------------------------------------------------------------
# Cancellation & spurious cancellation fail-closed behavior
# ---------------------------------------------------------------------------


async def test_external_task_cancellation_records_denied_and_never_approves() -> None:
    reader = _BlockingAsyncReader()
    out_stream = io.StringIO()
    provider = CLIApprovalProvider(
        input_stream=reader,
        output_stream=out_stream,
        operator_id="alice",
    )

    task = asyncio.create_task(
        provider.request_approval_result(_req(), _dec(), timeout_seconds=5.0)
    )
    await reader.entered.wait()
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task

    assert provider.last_result is not None
    assert provider.last_result.outcome is ApprovalOutcome.DENIED
    assert provider.last_result.approver is None
    assert "cancelled" in out_stream.getvalue().lower()


async def test_spurious_cancelled_error_from_stream_returns_denied() -> None:
    provider = CLIApprovalProvider(
        input_stream=_RaisingAsyncReader(asyncio.CancelledError()),
        output_stream=io.StringIO(),
        operator_id="alice",
    )

    result = await provider.request_approval_result(_req(), _dec(), timeout_seconds=5.0)

    assert result.outcome is ApprovalOutcome.DENIED
    assert result.approver is None


# ---------------------------------------------------------------------------
# Faulty streams, broken sanitizer, and invalid inputs fail closed
# ---------------------------------------------------------------------------


async def test_broken_streams_and_internal_errors_fail_closed_without_leaking() -> None:
    # 1. Broken output stream containing a secret in its OSError message.
    p_write = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=_BrokenOutputStream(),
        operator_id="alice",
    )
    res_write = await p_write.request_approval_result(_req(), _dec(), timeout_seconds=5.0)
    assert res_write.outcome is ApprovalOutcome.DENIED
    assert res_write.approver is None
    assert "AKIAIOSFODNN7EXAMPLE" not in res_write.reason

    # 2. Reader returning a non-str/bytes object.
    p_type = CLIApprovalProvider(
        input_stream=_BadTypeAsyncReader(),
        output_stream=io.StringIO(),
        operator_id="alice",
    )
    res_type = await p_type.request_approval_result(_req(), _dec(), timeout_seconds=5.0)
    assert res_type.outcome is ApprovalOutcome.DENIED
    assert res_type.approver is None

    # 3. Reader raising unexpected RuntimeError.
    p_err = CLIApprovalProvider(
        input_stream=_RaisingAsyncReader(RuntimeError("boom")),
        output_stream=io.StringIO(),
        operator_id="alice",
    )
    res_err = await p_err.request_approval_result(_req(), _dec(), timeout_seconds=5.0)
    assert res_err.outcome is ApprovalOutcome.DENIED
    assert res_err.approver is None

    # 4. Broken custom sanitizer fails closed before writing unredacted prompt.
    class _BrokenSanitizer(DefaultOutputSanitizer):
        def sanitize_json(self, payload: Any) -> Any:
            del payload
            raise RuntimeError("sanitizer failure")

    out_san = io.StringIO()
    p_san = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=out_san,
        operator_id="alice",
        sanitizer=_BrokenSanitizer(),
    )
    res_san = await p_san.request_approval_result(
        _req(arguments={"secret": "do-not-print"}),
        _dec(),
        timeout_seconds=5.0,
    )
    assert res_san.outcome is ApprovalOutcome.DENIED
    assert "do-not-print" not in out_san.getvalue()

    # 5. Invalid request/decision types passed dynamically.
    res_invalid = await p_err.request_approval_result(
        "not-a-request",  # type: ignore[arg-type]
        _dec(),
        timeout_seconds=5.0,
    )
    assert res_invalid.outcome is ApprovalOutcome.DENIED
    assert res_invalid.approver is None
