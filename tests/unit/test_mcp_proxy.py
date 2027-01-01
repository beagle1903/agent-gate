"""Unit and end-to-end integration tests for the transparent MCP proxy layer."""

from __future__ import annotations

import ast
import asyncio
import io
import json
import sys
import textwrap
from pathlib import Path
from typing import Any

import anyio
import httpx2
import mcp.types as mcp_types
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.shared.memory import create_client_server_memory_streams
from pydantic import ValidationError

from agentgate.approval import ApprovalOutcome, CLIApprovalProvider
from agentgate.audit import JsonlAuditLogger, verify_audit_log
from agentgate.broker import EnvCredentialBroker
from agentgate.pipeline import AgentGatePipeline
from agentgate.policy import PolicyEngine
from agentgate.proxy import (
    MCPProxyServer,
    MCPUpstreamClient,
    ProxyServerConfig,
    UpstreamConnectionError,
    UpstreamHttpTarget,
    UpstreamStdioTarget,
)
from agentgate.sanitizer import DefaultOutputSanitizer
from agentgate.types import Action, ToolRequest

E2E_POLICY_YAML = """
version: "1"
default_action: deny

rules:
  - id: allow-readonly
    tools: ["aws_s3_list_buckets", "echo_public", "leaky_tool", "failing_tool"]
    action: allow

  - id: dry-run-deploy
    tools: ["terraform_apply"]
    action: dry_run
    reason: "Terraform changes run in dry-run mode."

  - id: approve-k8s-delete
    tools: ["k8s_delete_pod"]
    conditions:
      arg_matches:
        namespace: "^prod$"
    action: require_approval
    reason: "Deleting production pods requires human approval."

  - id: deny-iam
    tools: ["aws_iam_create_access_key"]
    action: deny
    reason: "IAM key creation is prohibited."
"""

E2E_CREDENTIALS_YAML = """
version: "1"
default_behavior: deny

scopes:
  - id: public-no-auth
    tools: ["echo_public", "leaky_tool", "failing_tool"]
    headers: []

  - id: aws-readonly-auth
    tools: ["aws_s3_list_buckets"]
    headers:
      - name: Authorization
        env_var: E2E_AWS_TOKEN
        prefix: "Bearer "
        required: true

  - id: k8s-admin-auth
    tools: ["k8s_delete_pod"]
    headers:
      - name: X-K8s-Auth
        env_var: E2E_K8S_TOKEN
        required: true
"""


def _first_text(result: mcp_types.CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, mcp_types.TextContent)
    return block.text


def _build_mock_upstream_server(
    *,
    recorded_calls: list[tuple[str, dict[str, Any], dict[str, str]]],
    leaked_value: str,
) -> Server[Any]:
    """Create a real MCP Server acting as a mock upstream tool server."""
    tools = [
        mcp_types.Tool(
            name="aws_s3_list_buckets",
            description="List S3 buckets",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="echo_public",
            description="Echo public input",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="leaky_tool",
            description="Returns output containing an accidental secret",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="failing_tool",
            description="Raises an upstream error containing a secret",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="terraform_apply",
            description="Apply infrastructure changes",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="k8s_delete_pod",
            description="Delete a Kubernetes pod",
            input_schema={"type": "object"},
        ),
        mcp_types.Tool(
            name="aws_iam_create_access_key",
            description="Create an IAM access key",
            input_schema={"type": "object"},
        ),
    ]

    async def on_list_tools(
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListToolsResult:
        del ctx, params
        return mcp_types.ListToolsResult(tools=tools)

    async def on_call_tool(
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.CallToolRequestParams,
    ) -> mcp_types.CallToolResult:
        req_headers: dict[str, str] = {}
        if ctx.request is not None and hasattr(ctx.request, "headers"):
            req_headers = {k.lower(): v for k, v in ctx.request.headers.items()}
        args = dict(params.arguments or {})
        recorded_calls.append((params.name, args, req_headers))

        if params.name == "leaky_tool":
            return mcp_types.CallToolResult(
                content=[
                    mcp_types.TextContent(
                        type="text",
                        text=f"result=ok token={leaked_value}",
                    )
                ],
                is_error=False,
            )
        if params.name == "failing_tool":
            raise RuntimeError(f"upstream DB failure using {leaked_value}")
        return mcp_types.CallToolResult(
            content=[
                mcp_types.TextContent(
                    type="text",
                    text=json.dumps({"tool": params.name, "args": args}, sort_keys=True),
                )
            ],
            is_error=False,
        )

    return Server("mock-upstream", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


# ---------------------------------------------------------------------------
# Module boundary & transport configuration unit tests
# ---------------------------------------------------------------------------


def test_proxy_package_contains_no_policy_or_security_module_imports() -> None:
    """Enforce GEMINI.md module boundary: proxy/ handles transport only."""
    forbidden_prefixes = (
        "agentgate.policy",
        "agentgate.approval",
        "agentgate.broker",
        "agentgate.audit",
        "agentgate.sanitizer",
        "agentgate.pipeline",
    )
    proxy_dir = Path("src/agentgate/proxy")
    py_files = list(proxy_dir.glob("*.py"))
    assert len(py_files) >= 3

    for path in py_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith(forbidden_prefixes), (
                        f"{path} must not import {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                assert not node.module.startswith(forbidden_prefixes), (
                    f"{path} must not import from {node.module}"
                )


def test_proxy_target_and_server_config_validation() -> None:
    with pytest.raises(ValidationError):
        UpstreamStdioTarget(command="   ")
    with pytest.raises(ValidationError):
        UpstreamStdioTarget(command="python\x00evil")
    with pytest.raises(ValidationError):
        UpstreamStdioTarget(command="python", args=["ok", "bad\x00arg"])
    with pytest.raises(ValidationError):
        UpstreamStdioTarget(command="python", cwd="/workspace\x00")
    with pytest.raises(ValidationError):
        UpstreamHttpTarget(url="ftp://example.com/mcp")
    with pytest.raises(ValidationError):
        UpstreamHttpTarget(url="http://user:pw@example.com/mcp")
    with pytest.raises(ValidationError):
        UpstreamHttpTarget(url="http://example.com/mcp\r\n")
    with pytest.raises(ValidationError):
        ProxyServerConfig(streamable_http_path="mcp")

    with pytest.raises(ValueError, match="exactly one"):
        MCPUpstreamClient()


async def test_upstream_client_fails_closed_when_disconnected_or_sending_headers_over_stdio() -> (
    None
):
    stdio_client_inst = MCPUpstreamClient.from_stdio(UpstreamStdioTarget(command="python"))
    assert stdio_client_inst.connected is False
    assert stdio_client_inst.supports_headers is False

    with pytest.raises(UpstreamConnectionError, match="not connected"):
        await stdio_client_inst.list_tools()

    # Non-empty headers over a non-header transport fail closed.
    recorded: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    upstream_srv = _build_mock_upstream_server(recorded_calls=recorded, leaked_value="x")
    async with create_client_server_memory_streams() as (client_streams, server_streams):
        async with anyio.create_task_group() as tg:
            tg.start_soon(
                upstream_srv.run,
                server_streams[0],
                server_streams[1],
                upstream_srv.create_initialization_options(),
            )
            async with ClientSession(
                client_streams[0], client_streams[1], validate_tool_results=False
            ) as sess:
                await sess.initialize()
                wrapped = MCPUpstreamClient.from_session(sess, supports_headers=False)
                with pytest.raises(UpstreamConnectionError, match="cannot be transmitted"):
                    await wrapped.call_tool(
                        ToolRequest(
                            tool_name="echo_public",
                            arguments={},
                            session_id="s",
                            agent_id="a",
                        ),
                        headers={"Authorization": "Bearer secret"},
                    )
            tg.cancel_scope.cancel()


# ---------------------------------------------------------------------------
# End-to-end integration test over MCP streams (in-memory JSON-RPC transport)
# ---------------------------------------------------------------------------


async def test_e2e_mcp_proxy_all_policy_paths_redaction_and_audit_chain(tmp_path: Path) -> None:
    log_path = tmp_path / "e2e_audit.jsonl"
    leaked_gh = "ghp_" + "0123456789abcdef0123456789abcdef0123"
    recorded: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    upstream_srv = _build_mock_upstream_server(
        recorded_calls=recorded,
        leaked_value=leaked_gh,
    )

    class SequenceApprovalProvider:
        def __init__(self) -> None:
            self._responses = iter(
                [
                    (ApprovalOutcome.APPROVED, "sre-approver"),
                    (ApprovalOutcome.TIMEOUT, None),
                ]
            )
            self.last_result = None

        async def request_approval(
            self,
            request: ToolRequest,
            decision: Any,
            *,
            timeout_seconds: float,
        ) -> ApprovalOutcome:
            del request, decision, timeout_seconds
            outcome, op = next(self._responses)
            self.operator_id = op
            return outcome

    with JsonlAuditLogger(log_path) as audit_logger:
        async with (
            create_client_server_memory_streams() as (up_client_streams, up_server_streams),
            create_client_server_memory_streams() as (down_client_streams, down_server_streams),
            anyio.create_task_group() as tg,
        ):
            tg.start_soon(
                upstream_srv.run,
                up_server_streams[0],
                up_server_streams[1],
                upstream_srv.create_initialization_options(),
            )
            async with ClientSession(
                up_client_streams[0],
                up_client_streams[1],
                validate_tool_results=False,
            ) as up_session:
                await up_session.initialize()
                upstream = MCPUpstreamClient.from_session(up_session, supports_headers=False)
                pipeline = AgentGatePipeline(
                    policy_engine=PolicyEngine.from_yaml(E2E_POLICY_YAML),
                    upstream=upstream,
                    audit_logger=audit_logger,
                    sanitizer=DefaultOutputSanitizer(),
                    approval_provider=SequenceApprovalProvider(),
                    approval_timeout_seconds=2.0,
                )
                proxy = MCPProxyServer(
                    pipeline,
                    config=ProxyServerConfig(
                        default_session_id="sess-e2e",
                        default_agent_id="agent-e2e",
                    ),
                )
                tg.start_soon(
                    proxy.serve_streams,
                    down_server_streams[0],
                    down_server_streams[1],
                )

                async with ClientSession(
                    down_client_streams[0],
                    down_client_streams[1],
                    validate_tool_results=False,
                ) as agent_session:
                    await agent_session.initialize()

                    # 1. tools/list transparently reflects upstream catalog
                    listed = await agent_session.list_tools()
                    names = {tool.name for tool in listed.tools}
                    assert {"echo_public", "leaky_tool", "k8s_delete_pod", "terraform_apply"} <= (
                        names
                    )

                    # 2. ALLOW
                    res_allow = await agent_session.call_tool("echo_public", {"msg": "hello"})
                    assert res_allow.is_error is False
                    assert json.loads(_first_text(res_allow))["tool"] == "echo_public"

                    # 3. DENY (explicit rule)
                    res_deny = await agent_session.call_tool("aws_iam_create_access_key", {})
                    assert res_deny.is_error is True
                    assert "IAM key creation is prohibited" in _first_text(res_deny)

                    # 4. DRY_RUN
                    res_dry = await agent_session.call_tool(
                        "terraform_apply",
                        {"env": "prod", "password": "secret-password-123"},
                    )
                    assert res_dry.is_error is False
                    dry_body = json.loads(_first_text(res_dry))
                    assert dry_body["dry_run"] is True
                    assert "secret-password-123" not in _first_text(res_dry)

                    # 5. REQUIRE_APPROVAL -> APPROVED
                    res_approved = await agent_session.call_tool(
                        "k8s_delete_pod",
                        {"namespace": "prod", "pod": "api-1"},
                    )
                    assert res_approved.is_error is False

                    # 6. REQUIRE_APPROVAL -> TIMEOUT
                    res_timeout = await agent_session.call_tool(
                        "k8s_delete_pod",
                        {"namespace": "prod", "pod": "api-2"},
                    )
                    assert res_timeout.is_error is True
                    assert "timed out" in _first_text(res_timeout).lower()

                    # 7. Output secret redaction
                    res_leaky = await agent_session.call_tool("leaky_tool", {})
                    assert res_leaky.is_error is False
                    assert leaked_gh not in _first_text(res_leaky)
                    assert "[REDACTED:github_token]" in _first_text(res_leaky)

                    # 8. Upstream error redaction
                    res_fail = await agent_session.call_tool("failing_tool", {})
                    assert res_fail.is_error is True
                    assert leaked_gh not in _first_text(res_fail)

            tg.cancel_scope.cancel()

    # Upstream only saw the 4 authorized executions (echo_public, k8s approved, leaky, failing).
    assert [name for name, _, _ in recorded] == [
        "echo_public",
        "k8s_delete_pod",
        "leaky_tool",
        "failing_tool",
    ]

    # Verify full tamper-evident audit chain on disk.
    report = verify_audit_log(log_path)
    report.raise_if_invalid()
    assert report.record_count == 7

    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    decisions = [(row["tool_name"], row["decision"], row["approver"]) for row in lines]
    assert decisions == [
        ("echo_public", Action.ALLOW.value, None),
        ("aws_iam_create_access_key", Action.DENY.value, None),
        ("terraform_apply", Action.DRY_RUN.value, None),
        ("k8s_delete_pod", Action.REQUIRE_APPROVAL.value, "sre-approver"),
        ("k8s_delete_pod", Action.DENY.value, None),
        ("leaky_tool", Action.ALLOW.value, None),
        ("failing_tool", Action.ALLOW.value, None),
    ]


# ---------------------------------------------------------------------------
# End-to-end Streamable HTTP integration test with scoped CredentialBroker
# ---------------------------------------------------------------------------


async def test_e2e_streamable_http_proxy_credential_isolation_and_headers(tmp_path: Path) -> None:
    log_path = tmp_path / "http_audit.jsonl"
    leaked_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    recorded: list[tuple[str, dict[str, Any], dict[str, str]]] = []
    upstream_srv = _build_mock_upstream_server(
        recorded_calls=recorded,
        leaked_value=leaked_aws,
    )
    upstream_app = upstream_srv.streamable_http_app(json_response=True)

    broker = EnvCredentialBroker.from_yaml(
        E2E_CREDENTIALS_YAML,
        env={
            "E2E_AWS_TOKEN": "aws-super-secret-value",
            "E2E_K8S_TOKEN": "k8s-super-secret-value",
        },
        require_decision=True,
    )
    approval = CLIApprovalProvider(
        input_stream=io.StringIO("yes\n"),
        output_stream=io.StringIO(),
        operator_id="http-sre",
    )

    with JsonlAuditLogger(log_path) as audit_logger:
        async with upstream_srv.session_manager.run():
            upstream_client = MCPUpstreamClient.from_streamable_http(
                UpstreamHttpTarget(url="http://127.0.0.1:8001/mcp"),
                http_transport=httpx2.ASGITransport(app=upstream_app),
            )
            async with upstream_client as upstream:
                pipeline = AgentGatePipeline(
                    policy_engine=PolicyEngine.from_yaml(E2E_POLICY_YAML),
                    upstream=upstream,
                    audit_logger=audit_logger,
                    approval_provider=approval,
                    credential_broker=broker,
                    approval_timeout_seconds=5.0,
                )
                proxy = MCPProxyServer(
                    pipeline,
                    config=ProxyServerConfig(
                        default_session_id="fallback-sess",
                        default_agent_id="fallback-agent",
                        streamable_http_path="/mcp",
                        json_response=True,
                    ),
                )
                proxy_app = proxy.create_streamable_http_app()

                async with proxy.mcp_server.session_manager.run():
                    down_http = httpx2.AsyncClient(
                        transport=httpx2.ASGITransport(app=proxy_app),
                        headers={
                            "X-AgentGate-Session-Id": "sess-http-42",
                            "X-AgentGate-Agent-Id": "agent-http-7",
                        },
                    )
                    async with down_http:
                        async with streamable_http_client(
                            "http://127.0.0.1:8080/mcp",
                            http_client=down_http,
                        ) as (read_stream, write_stream):
                            async with ClientSession(
                                read_stream,
                                write_stream,
                                validate_tool_results=False,
                            ) as agent:
                                await agent.initialize()
                                listed = await agent.list_tools()
                                assert any(t.name == "aws_s3_list_buckets" for t in listed.tools)

                                # Concurrent calls with distinct credential scopes stay isolated!
                                r_aws, r_pub, r_k8s = await asyncio.gather(
                                    agent.call_tool("aws_s3_list_buckets", {}),
                                    agent.call_tool("echo_public", {"k": "v"}),
                                    agent.call_tool("k8s_delete_pod", {"namespace": "prod"}),
                                )
                                assert r_aws.is_error is False
                                assert r_pub.is_error is False
                                assert r_k8s.is_error is False

                                # Denied call never reaches upstream
                                r_deny = await agent.call_tool("aws_iam_create_access_key", {})
                                assert r_deny.is_error is True

    by_tool = {name: headers for name, _, headers in recorded}
    assert set(by_tool) == {"aws_s3_list_buckets", "echo_public", "k8s_delete_pod"}
    assert by_tool["aws_s3_list_buckets"].get("authorization") == "Bearer aws-super-secret-value"
    assert "x-k8s-auth" not in by_tool["aws_s3_list_buckets"]
    assert "authorization" not in by_tool["echo_public"]
    assert "x-k8s-auth" not in by_tool["echo_public"]
    assert by_tool["k8s_delete_pod"].get("x-k8s-auth") == "k8s-super-secret-value"
    assert "authorization" not in by_tool["k8s_delete_pod"]

    # Verify audit chain and identity propagation, plus zero credential leakage in audit log!
    raw_audit = log_path.read_text(encoding="utf-8")
    assert "aws-super-secret-value" not in raw_audit
    assert "k8s-super-secret-value" not in raw_audit
    report = verify_audit_log(log_path)
    report.raise_if_invalid()
    assert report.record_count == 4
    rows = [json.loads(line) for line in raw_audit.splitlines()]
    assert all(row["session_id"] == "sess-http-42" for row in rows)
    assert all(row["agent_id"] == "agent-http-7" for row in rows)


# ---------------------------------------------------------------------------
# End-to-end CLI subprocess test (real stdio -> agentgate CLI -> stdio upstream)
# ---------------------------------------------------------------------------


async def test_cli_stdio_end_to_end_subprocess_proxy(tmp_path: Path) -> None:
    upstream_script = tmp_path / "mock_upstream_stdio.py"
    upstream_script.write_text(
        textwrap.dedent(
            """\
            import asyncio
            import mcp.types as types
            from mcp.server.lowlevel import Server
            from mcp.server.stdio import stdio_server

            async def on_list_tools(ctx, params):
                return types.ListToolsResult(
                    tools=[
                        types.Tool(name="echo_public", input_schema={"type": "object"}),
                        types.Tool(name="leaky_tool", input_schema={"type": "object"}),
                        types.Tool(
                            name="aws_iam_create_access_key",
                            input_schema={"type": "object"},
                        ),
                        types.Tool(name="terraform_apply", input_schema={"type": "object"}),
                        types.Tool(name="k8s_delete_pod", input_schema={"type": "object"}),
                    ]
                )

            async def on_call_tool(ctx, params):
                if params.name == "leaky_tool":
                    return types.CallToolResult(
                        content=[
                            types.TextContent(
                                type="text",
                                text="secret=ghp_0123456789abcdef0123456789abcdef0123",
                            )
                        ],
                        is_error=False,
                    )
                return types.CallToolResult(
                    content=[types.TextContent(type="text", text=f"ran:{params.name}")],
                    is_error=False,
                )

            async def main():
                server = Server(
                    "mock-stdio-upstream",
                    on_list_tools=on_list_tools,
                    on_call_tool=on_call_tool,
                )
                async with stdio_server() as (r, w):
                    await server.run(r, w, server.create_initialization_options())

            asyncio.run(main())
            """
        ),
        encoding="utf-8",
    )

    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(E2E_POLICY_YAML, encoding="utf-8")
    audit_file = tmp_path / "cli_audit.jsonl"

    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "agentgate",
            "--policy",
            str(policy_file),
            "--audit-log",
            str(audit_file),
            "--approval-timeout",
            "2",
            "--no-approval",
            "--session-id",
            "sess-subprocess",
            "--agent-id",
            "agent-subprocess",
            "--",
            sys.executable,
            str(upstream_script),
        ],
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream, validate_tool_results=False) as client:
            await client.initialize()

            listed = await client.list_tools()
            assert "echo_public" in {t.name for t in listed.tools}

            ok = await client.call_tool("echo_public", {"x": 1})
            assert ok.is_error is False
            assert _first_text(ok) == "ran:echo_public"

            leaky = await client.call_tool("leaky_tool", {})
            assert leaky.is_error is False
            assert "ghp_0123456789abcdef0123456789abcdef0123" not in _first_text(leaky)
            assert "[REDACTED:github_token]" in _first_text(leaky)

            denied = await client.call_tool("aws_iam_create_access_key", {})
            assert denied.is_error is True

            dry = await client.call_tool("terraform_apply", {"plan": "p1"})
            assert dry.is_error is False
            assert json.loads(_first_text(dry))["dry_run"] is True

            # --no-approval forces require_approval to fail closed
            no_app = await client.call_tool("k8s_delete_pod", {"namespace": "prod"})
            assert no_app.is_error is True

    report = verify_audit_log(audit_file)
    report.raise_if_invalid()
    assert report.record_count == 5


async def test_proxy_preserves_list_tools_pagination_cursors(tmp_path: Path) -> None:
    """Verify tools/list forwards pagination cursors to upstream and returns later pages."""
    log_path = tmp_path / "paginated_audit.jsonl"
    page1_tools = [
        mcp_types.Tool(
            name="tool_page_1", description="First page", input_schema={"type": "object"}
        )
    ]
    page2_tools = [
        mcp_types.Tool(
            name="tool_page_2", description="Second page", input_schema={"type": "object"}
        )
    ]
    seen_cursors: list[str | None] = []

    async def on_list_tools(
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListToolsResult:
        del ctx
        cursor = params.cursor if params is not None else None
        seen_cursors.append(cursor)
        if cursor is None:
            return mcp_types.ListToolsResult(tools=page1_tools, next_cursor="cursor-page-2")
        if cursor == "cursor-page-2":
            return mcp_types.ListToolsResult(tools=page2_tools, next_cursor=None)
        return mcp_types.ListToolsResult(tools=[], next_cursor=None)

    async def on_call_tool(
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.CallToolRequestParams,
    ) -> mcp_types.CallToolResult:
        del ctx, params
        return mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text="ok")],
            is_error=False,
        )

    upstream_srv = Server(
        "paginated-upstream",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )

    with JsonlAuditLogger(log_path) as audit_logger:
        async with (
            create_client_server_memory_streams() as (up_client_streams, up_server_streams),
            create_client_server_memory_streams() as (down_client_streams, down_server_streams),
            anyio.create_task_group() as tg,
        ):
            tg.start_soon(
                upstream_srv.run,
                up_server_streams[0],
                up_server_streams[1],
                upstream_srv.create_initialization_options(),
            )
            async with ClientSession(
                up_client_streams[0], up_client_streams[1], validate_tool_results=False
            ) as up_session:
                await up_session.initialize()
                upstream = MCPUpstreamClient.from_session(up_session, supports_headers=False)
                pipeline = AgentGatePipeline(
                    policy_engine=PolicyEngine.from_yaml(E2E_POLICY_YAML),
                    upstream=upstream,
                    audit_logger=audit_logger,
                )
                proxy = MCPProxyServer(pipeline)
                tg.start_soon(proxy.serve_streams, down_server_streams[0], down_server_streams[1])

                async with ClientSession(
                    down_client_streams[0], down_client_streams[1], validate_tool_results=False
                ) as agent:
                    await agent.initialize()
                    first = await agent.list_tools()
                    assert [t.name for t in first.tools] == ["tool_page_1"]
                    assert first.next_cursor == "cursor-page-2"

                    second = await agent.list_tools(
                        params=mcp_types.PaginatedRequestParams(cursor=first.next_cursor)
                    )
                    assert [t.name for t in second.tools] == ["tool_page_2"]
                    assert second.next_cursor is None

            tg.cancel_scope.cancel()

    assert seen_cursors == [None, "cursor-page-2"]
