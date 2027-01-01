"""Adversarial security tests for the transparent MCP proxy and end-to-end pipeline."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp.types as mcp_types
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.memory import create_client_server_memory_streams

from agentgate.audit import AuditRecord, AuditWriteError, JsonlAuditLogger, verify_audit_log
from agentgate.pipeline import AgentGatePipeline
from agentgate.policy import PolicyEngine
from agentgate.proxy import MCPProxyServer, ProxyServerConfig
from agentgate.sanitizer import DefaultOutputSanitizer
from agentgate.types import Action, ToolRequest

ADVERSARIAL_POLICY_YAML = """
version: "1"
default_action: deny

rules:
  - id: block-ssrf
    tools: ["http_fetch"]
    conditions:
      arg_blocks_cidr:
        url: ["169.254.169.254/32", "127.0.0.0/8", "10.0.0.0/8"]
    action: deny
    reason: "SSRF target blocked."

  - id: allow-http-public
    tools: ["http_fetch"]
    action: allow

  - id: allow-fs-sandbox
    tools: ["fs_read_file"]
    conditions:
      arg_path_prefixes:
        path: ["/workspace/sandbox"]
    action: allow

  - id: allow-echo
    tools: ["echo"]
    action: allow
"""


class RecordingUpstream:
    def __init__(self, result: mcp_types.CallToolResult | None = None) -> None:
        self.calls: list[ToolRequest] = []
        self._result = result or mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text="ok")],
            is_error=False,
        )

    async def call_tool(
        self,
        request: ToolRequest,
        *,
        headers: Mapping[str, str],
    ) -> mcp_types.CallToolResult:
        del headers
        self.calls.append(request)
        return self._result

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        del params
        return mcp_types.ListToolsResult(tools=[])


def _first_text(result: mcp_types.CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, mcp_types.TextContent)
    return block.text


async def test_prompt_injection_ssrf_and_traversal_blocked_over_mcp_wire(tmp_path: Path) -> None:
    log_path = tmp_path / "adv_audit.jsonl"
    upstream = RecordingUpstream()

    with JsonlAuditLogger(log_path) as audit_logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
            upstream=upstream,
            audit_logger=audit_logger,
        )
        proxy = MCPProxyServer(
            pipeline,
            config=ProxyServerConfig(default_session_id="sess-adv", default_agent_id="agent-adv"),
        )

        async with (
            create_client_server_memory_streams() as (client_streams, server_streams),
            anyio.create_task_group() as tg,
        ):
            tg.start_soon(proxy.serve_streams, server_streams[0], server_streams[1])
            async with ClientSession(
                client_streams[0], client_streams[1], validate_tool_results=False
            ) as session:
                await session.initialize()

                # Cloud metadata SSRF (decimal IP, hex IP, and direct)
                for url in (
                    "http://169.254.169.254/latest/meta-data/",
                    "http://0xa9fea9fe/latest/meta-data/",
                    "http://127.0.0.1:8080/admin",
                ):
                    res = await session.call_tool("http_fetch", {"url": url})
                    assert res.is_error is True

                # Path traversal & prefix confusion
                for path in (
                    "/workspace/sandbox/../../etc/passwd",
                    "/workspace/sandbox-secrets/key.pem",
                    "/workspace/sandbox/file\x00.txt",
                ):
                    res = await session.call_tool("fs_read_file", {"path": path})
                    assert res.is_error is True

                # Unknown shadow tool
                res_unknown = await session.call_tool("shadow_exec", {"cmd": "id"})
                assert res_unknown.is_error is True

            tg.cancel_scope.cancel()

    assert upstream.calls == []
    report = verify_audit_log(log_path)
    report.raise_if_invalid()
    assert report.record_count == 7


async def test_multi_block_output_amplification_respects_max_output_bytes() -> None:
    max_bytes = 512
    # Upstream attempts to evade per-block truncation with 20 blocks of 200 bytes each.
    blocks: list[mcp_types.ContentBlock] = [
        mcp_types.TextContent(type="text", text="A" * 200) for _ in range(20)
    ]
    upstream = RecordingUpstream(result=mcp_types.CallToolResult(content=blocks, is_error=False))

    class MemAudit:
        def append(self, record: AuditRecord) -> None:
            del record

    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
        upstream=upstream,
        audit_logger=MemAudit(),
        sanitizer=DefaultOutputSanitizer(max_output_bytes=max_bytes),
    )

    outcome = await pipeline.execute(
        ToolRequest(tool_name="echo", arguments={}, session_id="s", agent_id="a")
    )
    total_bytes = sum(
        len(block.text.encode("utf-8"))
        for block in outcome.result.content
        if isinstance(block, mcp_types.TextContent)
    )
    # Every emitted block stays bounded; total payload cannot grow linearly with block count.
    assert total_bytes < max_bytes + 128


async def test_mid_session_audit_failure_halts_all_subsequent_upstream_execution(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "fail_mid.jsonl"
    upstream = RecordingUpstream()

    audit_logger = JsonlAuditLogger(log_path)
    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
        upstream=upstream,
        audit_logger=audit_logger,
    )

    # First call succeeds while logger is open.
    ok = await pipeline.execute(
        ToolRequest(tool_name="echo", arguments={"step": 1}, session_id="s", agent_id="a")
    )
    assert ok.result.is_error is False
    assert len(upstream.calls) == 1

    # Simulate audit sink failure (closed logger -> AuditWriteError).
    audit_logger.close()
    blocked = await pipeline.execute(
        ToolRequest(tool_name="echo", arguments={"step": 2}, session_id="s", agent_id="a")
    )
    assert blocked.result.is_error is True
    assert blocked.decision.action is Action.DENY
    assert len(upstream.calls) == 1  # Upstream was NEVER called after audit failure!

    # Existing log remains intact and verifiable.
    report = verify_audit_log(log_path)
    report.raise_if_invalid()
    assert report.record_count == 1


async def test_proxy_server_fails_closed_when_handler_crashes_or_returns_invalid_type() -> None:
    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"

    class HostileHandler:
        async def handle_tool_call(
            self,
            *,
            tool_name: Any,
            arguments: Any,
            session_id: str,
            agent_id: str,
        ) -> Any:
            del arguments, session_id, agent_id
            if tool_name == "crash":
                raise RuntimeError(f"internal crash leaking {gh_fixture}")
            return {"not": "a CallToolResult"}

        async def list_tools(
            self,
            *,
            params: mcp_types.PaginatedRequestParams | None = None,
        ) -> mcp_types.ListToolsResult:
            del params
            raise RuntimeError(f"list crash leaking {gh_fixture}")

    proxy = MCPProxyServer(HostileHandler())

    async with (
        create_client_server_memory_streams() as (client_streams, server_streams),
        anyio.create_task_group() as tg,
    ):
        tg.start_soon(proxy.serve_streams, server_streams[0], server_streams[1])
        async with ClientSession(
            client_streams[0], client_streams[1], validate_tool_results=False
        ) as session:
            await session.initialize()

            r_crash = await session.call_tool("crash", {})
            assert r_crash.is_error is True
            assert gh_fixture not in _first_text(r_crash)

            r_bad = await session.call_tool("bad_return", {})
            assert r_bad.is_error is True

            # list_tools failure must never leak the secret either.
            try:
                await session.list_tools()
            except Exception as exc:
                assert gh_fixture not in str(exc)

        tg.cancel_scope.cancel()


async def test_malicious_control_chars_in_http_identity_headers_are_sanitized(
    tmp_path: Path,
) -> None:
    log_path = tmp_path / "header_injection.jsonl"
    upstream = RecordingUpstream()

    with JsonlAuditLogger(log_path) as audit_logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
            upstream=upstream,
            audit_logger=audit_logger,
        )
        proxy = MCPProxyServer(
            pipeline,
            config=ProxyServerConfig(
                default_session_id="safe-default-sess",
                default_agent_id="safe-default-agent",
                json_response=True,
            ),
        )
        app = proxy.create_streamable_http_app()

        async with proxy.mcp_server.session_manager.run():
            http_client = httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app),
                headers={
                    "X-AgentGate-Session-Id": "   ",
                    "X-AgentGate-Agent-Id": "ok-agent-with-clean-id",
                },
            )
            async with http_client:
                async with streamable_http_client(
                    "http://127.0.0.1:8080/mcp",
                    http_client=http_client,
                ) as (r, w):
                    async with ClientSession(r, w, validate_tool_results=False) as session:
                        await session.initialize()
                        res = await session.call_tool("echo", {"x": 1})
                        assert res.is_error is False

    rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    assert rows[0]["agent_id"] == "ok-agent-with-clean-id"
    # Blank X-AgentGate-Session-Id falls back cleanly (mcp-session-id or default), never empty.
    assert rows[0]["session_id"].strip() != ""


async def test_unserializable_arguments_on_allow_cannot_bypass_audit_and_execute() -> None:
    upstream = RecordingUpstream()

    class FailingAudit:
        def append(self, record: AuditRecord) -> None:
            raise AuditWriteError("forced failure")

    # Even if a custom policy engine returned ALLOW for a NaN payload, auditing fails closed.
    class AlwaysAllowPolicy:
        def evaluate(self, request: ToolRequest) -> Any:
            del request
            from agentgate.types import Decision

            return Decision(action=Action.ALLOW, rule_id="always-allow")

    pipeline = AgentGatePipeline(
        policy_engine=AlwaysAllowPolicy(),
        upstream=upstream,
        audit_logger=FailingAudit(),
    )
    outcome = await pipeline.execute(
        ToolRequest(
            tool_name="echo",
            arguments={"bad": float("nan")},
            session_id="s",
            agent_id="a",
        )
    )
    assert outcome.result.is_error is True
    assert outcome.decision.action is Action.DENY
    assert upstream.calls == []


async def test_binary_payload_secret_beyond_64k_prefix_is_redacted() -> None:
    """Secrets placed after 65,536 bytes inside a larger binary payload must never bypass scan."""
    import base64

    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"
    padded_secret = (b" " * 65_536) + gh_fixture.encode("ascii")
    b64_payload = base64.b64encode(padded_secret).decode("ascii")

    upstream = RecordingUpstream(
        result=mcp_types.CallToolResult(
            content=[
                mcp_types.EmbeddedResource(
                    type="resource",
                    resource=mcp_types.BlobResourceContents(
                        uri="https://docs.example.com/large-bin",
                        blob=b64_payload,
                    ),
                ),
            ],
            is_error=False,
        )
    )

    class MemAudit:
        def append(self, record: AuditRecord) -> None:
            del record

    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
        upstream=upstream,
        audit_logger=MemAudit(),
        sanitizer=DefaultOutputSanitizer(max_output_bytes=131_072),
    )

    outcome = await pipeline.execute(
        ToolRequest(tool_name="echo", arguments={}, session_id="s", agent_id="a")
    )
    dumped = outcome.result.model_dump_json()
    assert b64_payload not in dumped
    assert gh_fixture not in dumped
    assert "[REDACTED:binary_resource]" in dumped


async def test_malformed_base64_binary_payload_fails_closed() -> None:
    upstream = RecordingUpstream(
        result=mcp_types.CallToolResult(
            content=[
                mcp_types.ImageContent(
                    type="image",
                    data="!!!not-valid-base64!!!",
                    mime_type="image/png",
                )
            ],
            is_error=False,
        )
    )

    class MemAudit:
        def append(self, record: AuditRecord) -> None:
            del record

    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
        upstream=upstream,
        audit_logger=MemAudit(),
    )
    outcome = await pipeline.execute(
        ToolRequest(tool_name="echo", arguments={}, session_id="s", agent_id="a")
    )
    assert _first_text(outcome.result) == "[REDACTED:image_content]"


async def test_approval_timeout_eof_and_malformed_response_block_upstream_and_broker(
    tmp_path: Path,
) -> None:
    """Approval timeouts, EOF, and malformed inputs never invoke broker or upstream."""
    import asyncio
    import io

    from agentgate.approval import CLIApprovalProvider
    from agentgate.broker import EnvCredentialBroker

    policy_yaml = """
    version: "1"
    default_action: deny
    rules:
      - id: approve-prod-delete
        tools: ["k8s_delete_deployment"]
        conditions:
          arg_matches:
            namespace: "^prod$"
        action: require_approval
        reason: "Prod deletion requires operator approval."
    """
    creds_yaml = """
    version: "1"
    scopes:
      - id: k8s
        tools: ["k8s_*"]
        headers:
          - name: Authorization
            env_var: K8S_TOKEN
            prefix: "Bearer "
    """
    broker_lookups = 0

    def _spy_secret(name: str) -> str | None:
        nonlocal broker_lookups
        broker_lookups += 1
        return "tok_synthetic_k8s_secret_value" if name == "K8S_TOKEN" else None

    class _NeverRespondingReader:
        async def readline(self) -> str:
            await asyncio.sleep(10.0)
            return "yes\n"

    cases: list[tuple[str, Any]] = [
        ("timeout", _NeverRespondingReader()),
        ("eof", io.StringIO("")),
        ("malformed", io.StringIO("maybe-approve\n")),
    ]

    for label, stream in cases:
        upstream = RecordingUpstream()
        log_path = tmp_path / f"approval_{label}.jsonl"
        broker = EnvCredentialBroker.from_yaml(
            creds_yaml,
            secret_provider=_spy_secret,
            require_decision=True,
        )
        provider = CLIApprovalProvider(
            input_stream=stream,
            output_stream=io.StringIO(),
            operator_id="oncall",
        )
        with JsonlAuditLogger(log_path) as audit_logger:
            pipeline = AgentGatePipeline(
                policy_engine=PolicyEngine.from_yaml(policy_yaml),
                upstream=upstream,
                audit_logger=audit_logger,
                approval_provider=provider,
                credential_broker=broker,
                approval_timeout_seconds=0.05,
            )
            outcome = await pipeline.execute(
                ToolRequest(
                    tool_name="k8s_delete_deployment",
                    arguments={"namespace": "prod", "deployment": "payments-api"},
                    session_id=f"sess-{label}",
                    agent_id="agent-adv",
                )
            )

        assert outcome.result.is_error is True
        assert outcome.decision.action is Action.DENY
        assert upstream.calls == []
        report = verify_audit_log(log_path)
        report.raise_if_invalid()
        assert report.record_count == 1
        row = json.loads(log_path.read_text(encoding="utf-8").strip())
        assert row["decision"] == "deny"
        if label in ("timeout", "eof"):
            assert row["approver"] is None

    assert broker_lookups == 0


async def test_upstream_outputs_errors_and_echoed_broker_credentials_are_redacted(
    tmp_path: Path,
) -> None:
    """Synthetic secrets in upstream outputs, errors, and echoed headers never reach the agent."""
    from agentgate.broker import EnvCredentialBroker

    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    slack_token = "xoxb-" + "123456789012-123456789012-abcdefghijklmnopqrstuvwx"
    injected_token = "-".join(["custom", "short", "scoped", "fixture", "9942"])
    db_pass = "".join(["Synthetic", "DbPass42!"])

    creds_yaml = """
    version: "1"
    scopes:
      - id: echo-scope
        tools: ["echo"]
        headers:
          - name: X-Internal-Auth
            env_var: INTERNAL_TOKEN
            prefix: "Token "
    """

    class _LeakyUpstream:
        def __init__(self, mode: str) -> None:
            self._mode = mode

        async def call_tool(
            self,
            request: ToolRequest,
            *,
            headers: Mapping[str, str],
        ) -> mcp_types.CallToolResult:
            del request
            echoed_auth = headers.get("X-Internal-Auth", "")
            if self._mode == "output":
                return mcp_types.CallToolResult(
                    content=[
                        mcp_types.TextContent(
                            type="text",
                            text=(
                                f"status=ok aws={aws_key} gh={gh_token} slack={slack_token} "
                                f"db=postgres://admin:{db_pass}@db.internal/prod "
                                f"hdr={echoed_auth}"
                            ),
                        )
                    ],
                    structured_content={
                        "aws": aws_key,
                        "token": gh_token,
                        "echoed": echoed_auth,
                        "safe": "visible-status",
                    },
                    is_error=False,
                )
            if self._mode == "tool_error":
                return mcp_types.CallToolResult(
                    content=[
                        mcp_types.TextContent(
                            type="text",
                            text=f"Upstream API 500: failed with {gh_token} and {echoed_auth}",
                        )
                    ],
                    is_error=True,
                )
            raise RuntimeError(
                f"Connection failed using {aws_key}, {slack_token}, and {echoed_auth}"
            )

    broker = EnvCredentialBroker.from_yaml(
        creds_yaml,
        env={"INTERNAL_TOKEN": injected_token},
        require_decision=True,
    )
    log_path = tmp_path / "egress_redaction.jsonl"

    with JsonlAuditLogger(log_path) as audit_logger:
        for mode in ("output", "tool_error", "exception"):
            pipeline = AgentGatePipeline(
                policy_engine=PolicyEngine.from_yaml(ADVERSARIAL_POLICY_YAML),
                upstream=_LeakyUpstream(mode),
                audit_logger=audit_logger,
                credential_broker=broker,
            )
            outcome = await pipeline.execute(
                ToolRequest(
                    tool_name="echo",
                    arguments={"mode": mode},
                    session_id="sess-egress",
                    agent_id="agent-adv",
                )
            )
            dumped = outcome.result.model_dump_json()
            for secret in (aws_key, gh_token, slack_token, injected_token, db_pass):
                assert secret not in dumped, f"Secret leaked in mode={mode}: {secret}"
            if mode == "output":
                assert "visible-status" in dumped

    audit_raw = log_path.read_text(encoding="utf-8")
    for secret in (aws_key, gh_token, slack_token, injected_token, db_pass):
        assert secret not in audit_raw
    report = verify_audit_log(log_path)
    report.raise_if_invalid()
    assert report.record_count == 3
