"""Command-line entrypoint for running the AgentGate MCP security proxy.

All diagnostic output and error messages are written exclusively to ``stderr``
so downstream MCP ``stdio`` JSON-RPC framing on ``stdout`` is never corrupted.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from pydantic import ValidationError

from agentgate.approval import (
    DEFAULT_APPROVAL_TIMEOUT_SECONDS,
    CLIApprovalConfig,
    CLIApprovalProvider,
)
from agentgate.audit import JsonlAuditLogger
from agentgate.broker import EnvCredentialBroker
from agentgate.pipeline import AgentGatePipeline
from agentgate.policy import PolicyEngine
from agentgate.proxy import (
    MCPProxyServer,
    MCPUpstreamClient,
    ProxyServerConfig,
    TransportMode,
    UpstreamHttpTarget,
    UpstreamStdioTarget,
)
from agentgate.sanitizer import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DefaultOutputSanitizer,
    sanitize_error_message,
)


@dataclass(frozen=True, slots=True)
class CLIConfig:
    """Validated runtime configuration parsed from CLI arguments."""

    policy_path: Path
    audit_log_path: Path
    credentials_path: Path | None
    approval_timeout_seconds: float
    operator_id: str | None
    no_approval: bool
    max_output_bytes: int
    transport: TransportMode
    proxy_config: ProxyServerConfig
    upstream_stdio: UpstreamStdioTarget | None
    upstream_http: UpstreamHttpTarget | None


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for ``agentgate``."""
    parser = argparse.ArgumentParser(
        prog="agentgate",
        description=(
            "AgentGate: fail-closed deterministic MCP security proxy, "
            "approval gate, credential broker, and hash-chained audit harness."
        ),
    )
    parser.add_argument(
        "--policy",
        required=True,
        type=Path,
        help="Path to the YAML security policy file (required).",
    )
    parser.add_argument(
        "--audit-log",
        required=True,
        type=Path,
        help="Path to the append-only hash-chained JSONL audit log (required).",
    )
    parser.add_argument(
        "--credentials",
        default=None,
        type=Path,
        help="Optional path to the YAML credential broker mapping file.",
    )
    parser.add_argument(
        "--approval-timeout",
        default=DEFAULT_APPROVAL_TIMEOUT_SECONDS,
        type=float,
        help=(
            "Human-in-the-loop approval timeout in seconds "
            f"(default: {DEFAULT_APPROVAL_TIMEOUT_SECONDS:g})."
        ),
    )
    parser.add_argument(
        "--operator-id",
        default=None,
        help="Operator identifier recorded on CLI approvals (falls back to AGENTGATE_OPERATOR/OS).",
    )
    parser.add_argument(
        "--no-approval",
        action="store_true",
        help="Disable interactive CLI approval (all require_approval calls fail closed).",
    )
    parser.add_argument(
        "--max-output-bytes",
        default=DEFAULT_MAX_OUTPUT_BYTES,
        type=int,
        help=(
            "Maximum UTF-8 byte length of sanitized tool outputs "
            f"(default: {DEFAULT_MAX_OUTPUT_BYTES})."
        ),
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Default session identifier for audit records (auto-generated if omitted).",
    )
    parser.add_argument(
        "--agent-id",
        default="mcp-client",
        help="Default agent identifier for audit records (default: mcp-client).",
    )
    parser.add_argument(
        "--transport",
        default=TransportMode.STDIO.value,
        choices=[mode.value for mode in TransportMode],
        help="Downstream MCP transport served by AgentGate (default: stdio).",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind host for streamable-http transport (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        default=8080,
        type=int,
        help="Bind port for streamable-http transport (default: 8080).",
    )
    parser.add_argument(
        "--http-path",
        default="/mcp",
        help="Endpoint path for streamable-http transport (default: /mcp).",
    )
    parser.add_argument(
        "--stateless-http",
        action="store_true",
        help="Serve streamable-http in stateless mode (no persistent HTTP sessions).",
    )
    parser.add_argument(
        "--upstream-url",
        default=None,
        help="Upstream Streamable HTTP MCP server URL (http:// or https://).",
    )
    parser.add_argument(
        "--upstream-command",
        default=None,
        help="Executable to spawn an upstream stdio MCP server.",
    )
    parser.add_argument(
        "--upstream-arg",
        action="append",
        default=[],
        help="Argument passed to --upstream-command (repeatable).",
    )
    parser.add_argument(
        "--upstream-cwd",
        default=None,
        help="Working directory for the upstream stdio MCP server.",
    )
    parser.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Alternative upstream stdio command specified after '--' (e.g. -- python server.py).",
    )
    return parser


def _normalize_argv(raw_argv: Sequence[str]) -> list[str]:
    """Allow flag-like values (such as ``-m``) immediately after ``--upstream-arg``."""
    normalized: list[str] = []
    idx = 0
    while idx < len(raw_argv):
        arg = raw_argv[idx]
        if arg == "--":
            normalized.extend(raw_argv[idx:])
            break
        if arg == "--upstream-arg" and idx + 1 < len(raw_argv):
            normalized.append(f"--upstream-arg={raw_argv[idx + 1]}")
            idx += 2
            continue
        normalized.append(arg)
        idx += 1
    return normalized


def parse_args(argv: Sequence[str] | None = None) -> CLIConfig:
    """Parse and strictly validate CLI arguments into a :class:`CLIConfig`."""
    parser = build_parser()
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    ns = parser.parse_args(_normalize_argv(raw_argv))

    if not math.isfinite(ns.approval_timeout) or ns.approval_timeout <= 0.0:
        parser.error("--approval-timeout must be a finite positive number")
    if ns.max_output_bytes < 128:
        parser.error("--max-output-bytes must be at least 128")

    remainder: list[str] = list(ns.upstream_cmd)
    if remainder and remainder[0] == "--":
        remainder = remainder[1:]

    has_url = ns.upstream_url is not None
    has_flag_cmd = ns.upstream_command is not None
    has_pos_cmd = len(remainder) > 0

    if has_url and (has_flag_cmd or has_pos_cmd):
        parser.error("Specify either --upstream-url or an upstream stdio command, not both")
    if has_flag_cmd and has_pos_cmd:
        parser.error(
            "Specify either --upstream-command or a positional '-- <cmd>' target, not both"
        )
    if not has_url and not has_flag_cmd and not has_pos_cmd:
        parser.error(
            "An upstream MCP target is required: pass --upstream-url, "
            "--upstream-command, or '-- <command> [args...]'"
        )
    if has_url and (ns.upstream_arg or ns.upstream_cwd is not None):
        parser.error("--upstream-arg and --upstream-cwd cannot be used with --upstream-url")

    upstream_stdio: UpstreamStdioTarget | None = None
    upstream_http: UpstreamHttpTarget | None = None
    try:
        if has_url:
            upstream_http = UpstreamHttpTarget(url=ns.upstream_url)
        elif has_flag_cmd:
            upstream_stdio = UpstreamStdioTarget(
                command=ns.upstream_command,
                args=list(ns.upstream_arg),
                cwd=ns.upstream_cwd,
            )
        else:
            upstream_stdio = UpstreamStdioTarget(
                command=remainder[0],
                args=remainder[1:],
                cwd=ns.upstream_cwd,
            )

        proxy_kwargs: dict[str, object] = {
            "default_agent_id": ns.agent_id,
            "host": ns.host,
            "port": ns.port,
            "streamable_http_path": ns.http_path,
            "stateless_http": ns.stateless_http,
        }
        if ns.session_id is not None:
            proxy_kwargs["default_session_id"] = ns.session_id
        proxy_config = ProxyServerConfig.model_validate(proxy_kwargs)
    except ValidationError as exc:
        first_msg = exc.errors(include_url=False, include_input=False)[0]["msg"]
        parser.error(f"invalid configuration: {first_msg}")

    return CLIConfig(
        policy_path=ns.policy,
        audit_log_path=ns.audit_log,
        credentials_path=ns.credentials,
        approval_timeout_seconds=float(ns.approval_timeout),
        operator_id=ns.operator_id,
        no_approval=bool(ns.no_approval),
        max_output_bytes=int(ns.max_output_bytes),
        transport=TransportMode(ns.transport),
        proxy_config=proxy_config,
        upstream_stdio=upstream_stdio,
        upstream_http=upstream_http,
    )


async def run_proxy(config: CLIConfig) -> None:
    """Load security controls, connect to upstream, and serve the MCP proxy."""
    policy_engine = PolicyEngine.from_file(config.policy_path)
    credential_broker = (
        EnvCredentialBroker.from_file(config.credentials_path, require_decision=True)
        if config.credentials_path is not None
        else None
    )
    sanitizer = DefaultOutputSanitizer(max_output_bytes=config.max_output_bytes)

    approval_provider: CLIApprovalProvider | None = None
    if not config.no_approval:
        # In stdio mode, MCP owns stdin/stdout (fd 0/1 are diverted), so prompts
        # must use the controlling TTY rather than stdin/stdout.
        use_tty = config.transport is TransportMode.STDIO
        approval_provider = CLIApprovalProvider(
            operator_id=config.operator_id,
            config=CLIApprovalConfig(
                default_timeout_seconds=config.approval_timeout_seconds,
                use_tty=use_tty,
            ),
        )

    if config.upstream_stdio is not None:
        upstream_client = MCPUpstreamClient.from_stdio(config.upstream_stdio)
    elif config.upstream_http is not None:
        upstream_client = MCPUpstreamClient.from_streamable_http(config.upstream_http)
    else:  # pragma: no cover - enforced by parse_args
        raise ValueError("No upstream MCP target configured.")

    with JsonlAuditLogger(config.audit_log_path) as audit_logger:
        async with upstream_client as upstream:
            pipeline = AgentGatePipeline(
                policy_engine=policy_engine,
                upstream=upstream,
                audit_logger=audit_logger,
                sanitizer=sanitizer,
                approval_provider=approval_provider,
                credential_broker=credential_broker,
                approval_timeout_seconds=config.approval_timeout_seconds,
            )
            proxy = MCPProxyServer(pipeline, config=config.proxy_config)
            if config.transport is TransportMode.STDIO:
                await proxy.serve_stdio()
            else:
                await proxy.serve_streamable_http()


def main(argv: Sequence[str] | None = None, *, err_stream: TextIO | None = None) -> int:
    """CLI entrypoint returning an exit status code."""
    err = err_stream if err_stream is not None else sys.stderr
    try:
        config = parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        return code if isinstance(code, int) else 1

    try:
        asyncio.run(run_proxy(config))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        safe_msg = sanitize_error_message(exc)
        err.write(f"agentgate error: {safe_msg}\n")
        err.flush()
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = ["CLIConfig", "build_parser", "main", "parse_args", "run_proxy"]
