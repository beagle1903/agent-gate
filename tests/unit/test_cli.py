"""Unit tests for the AgentGate CLI argument parsing and entrypoint."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest

from agentgate.cli import CLIConfig, main, parse_args
from agentgate.proxy import TransportMode


def test_parse_args_upstream_url_and_streamable_http(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    audit = tmp_path / "audit.jsonl"
    creds = tmp_path / "credentials.yaml"

    cfg = parse_args(
        [
            "--policy",
            str(policy),
            "--audit-log",
            str(audit),
            "--credentials",
            str(creds),
            "--approval-timeout",
            "15.5",
            "--operator-id",
            "oncall-sre",
            "--max-output-bytes",
            "4096",
            "--session-id",
            "sess-cli",
            "--agent-id",
            "agent-cli",
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            "9090",
            "--http-path",
            "/gateway",
            "--stateless-http",
            "--upstream-url",
            "http://127.0.0.1:8000/mcp",
        ]
    )

    assert cfg.policy_path == policy
    assert cfg.audit_log_path == audit
    assert cfg.credentials_path == creds
    assert cfg.approval_timeout_seconds == 15.5
    assert cfg.operator_id == "oncall-sre"
    assert cfg.no_approval is False
    assert cfg.max_output_bytes == 4096
    assert cfg.transport is TransportMode.STREAMABLE_HTTP
    assert cfg.proxy_config.default_session_id == "sess-cli"
    assert cfg.proxy_config.default_agent_id == "agent-cli"
    assert cfg.proxy_config.port == 9090
    assert cfg.proxy_config.streamable_http_path == "/gateway"
    assert cfg.proxy_config.stateless_http is True
    assert cfg.upstream_http is not None
    assert cfg.upstream_http.url == "http://127.0.0.1:8000/mcp"
    assert cfg.upstream_stdio is None


def test_parse_args_upstream_stdio_flag_and_positional(tmp_path: Path) -> None:
    policy = tmp_path / "policy.yaml"
    audit = tmp_path / "audit.jsonl"

    cfg_flag = parse_args(
        [
            "--policy",
            str(policy),
            "--audit-log",
            str(audit),
            "--no-approval",
            "--upstream-command",
            "python",
            "--upstream-arg",
            "-m",
            "--upstream-arg",
            "mock_server",
            "--upstream-cwd",
            str(tmp_path),
        ]
    )
    assert cfg_flag.no_approval is True
    assert cfg_flag.transport is TransportMode.STDIO
    assert cfg_flag.upstream_stdio is not None
    assert cfg_flag.upstream_stdio.command == "python"
    assert cfg_flag.upstream_stdio.args == ["-m", "mock_server"]
    assert cfg_flag.upstream_stdio.cwd == str(tmp_path)
    assert cfg_flag.upstream_http is None

    cfg_pos = parse_args(
        [
            "--policy",
            str(policy),
            "--audit-log",
            str(audit),
            "--",
            "python",
            "server.py",
            "--verbose",
        ]
    )
    assert cfg_pos.upstream_stdio is not None
    assert cfg_pos.upstream_stdio.command == "python"
    assert cfg_pos.upstream_stdio.args == ["server.py", "--verbose"]


@pytest.mark.parametrize(
    "bad_args",
    [
        # Missing upstream target
        ["--policy", "p.yaml", "--audit-log", "a.jsonl"],
        # Both URL and command
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--upstream-url",
            "http://127.0.0.1:8000/mcp",
            "--upstream-command",
            "python",
        ],
        # Both --upstream-command and positional command
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--upstream-command",
            "python",
            "--",
            "python",
            "srv.py",
        ],
        # --upstream-arg with --upstream-url
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--upstream-url",
            "http://127.0.0.1:8000/mcp",
            "--upstream-arg",
            "x",
        ],
        # Non-positive timeout
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--approval-timeout",
            "0",
            "--upstream-command",
            "python",
        ],
        # Invalid max-output-bytes
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--max-output-bytes",
            "10",
            "--upstream-command",
            "python",
        ],
        # Non-HTTP upstream URL
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--upstream-url",
            "file:///etc/passwd",
        ],
        # Embedded credentials in upstream URL
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--upstream-url",
            "https://user:pass@example.com/mcp",
        ],
        # Invalid HTTP path (no leading slash)
        [
            "--policy",
            "p.yaml",
            "--audit-log",
            "a.jsonl",
            "--http-path",
            "no-slash",
            "--upstream-command",
            "python",
        ],
    ],
)
def test_parse_args_rejects_invalid_configurations(bad_args: list[str]) -> None:
    with pytest.raises(SystemExit) as exc_info:
        parse_args(bad_args)
    assert exc_info.value.code == 2


def test_main_fails_closed_on_missing_or_invalid_policy_writing_only_stderr(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    err_buf = io.StringIO()
    code = main(
        [
            "--policy",
            str(tmp_path / "missing.yaml"),
            "--audit-log",
            str(tmp_path / "audit.jsonl"),
            "--upstream-command",
            "python",
        ],
        err_stream=err_buf,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "agentgate error:" in err_buf.getvalue()


def test_main_handles_keyboard_interrupt_and_argument_errors(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    code_usage = main(["--policy", "only.yaml"])
    assert code_usage == 2

    async def _interrupt(_cfg: CLIConfig) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("agentgate.cli.run_proxy", _interrupt)
    code_int = main(
        [
            "--policy",
            str(tmp_path / "policy.yaml"),
            "--audit-log",
            str(tmp_path / "audit.jsonl"),
            "--upstream-command",
            "python",
        ]
    )
    assert code_int == 0


def test_main_sanitizes_secret_in_startup_exception(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"

    async def _boom(_cfg: Any) -> None:
        raise RuntimeError(f"failed connecting with token={gh_fixture}")

    monkeypatch.setattr("agentgate.cli.run_proxy", _boom)
    err_buf = io.StringIO()
    code = main(
        [
            "--policy",
            str(tmp_path / "policy.yaml"),
            "--audit-log",
            str(tmp_path / "audit.jsonl"),
            "--upstream-command",
            "python",
        ],
        err_stream=err_buf,
    )
    assert code == 1
    assert gh_fixture not in err_buf.getvalue()
    assert "agentgate error:" in err_buf.getvalue()
