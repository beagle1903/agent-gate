"""Unit tests for the end-to-end fail-closed AgentGate request pipeline."""

from __future__ import annotations

import base64
import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import mcp.types as mcp_types
import pytest

from agentgate.approval import (
    ApprovalOutcome,
    CLIApprovalProvider,
)
from agentgate.audit import (
    AuditRecord,
    AuditWriteError,
    JsonlAuditLogger,
    verify_audit_log,
)
from agentgate.broker import EnvCredentialBroker, SecretHeaders
from agentgate.pipeline import AgentGatePipeline
from agentgate.policy import FailClosedPolicyEngine, PolicyEngine
from agentgate.sanitizer import (
    SAFE_ERROR_MESSAGE,
    SAFE_FALLBACK_MESSAGE,
    DefaultOutputSanitizer,
)
from agentgate.types import Action, Decision, ToolRequest

SAMPLE_POLICY_YAML = """
version: "1"
default_action: deny

rules:
  - id: allow-readonly
    tools: ["aws_s3_list*", "public_*"]
    action: allow

  - id: dry-run-terraform
    tools: ["terraform_apply"]
    action: dry_run
    reason: "Terraform mutations run in simulation mode."

  - id: approve-k8s-delete
    tools: ["k8s_delete_*"]
    conditions:
      arg_matches:
        namespace: "^prod$"
    action: require_approval
    reason: "Production Kubernetes deletions require human approval."

  - id: deny-iam
    tools: ["aws_iam_*"]
    action: deny
    reason: "IAM changes are strictly prohibited."
"""

SAMPLE_CREDENTIALS_YAML = """
version: "1"
default_behavior: deny

scopes:
  - id: public-none
    tools: ["public_*"]
    headers: []

  - id: aws-scope
    tools: ["aws_s3_list*"]
    headers:
      - name: Authorization
        env_var: AWS_PROXY_TOKEN
        prefix: "Bearer "
        required: true

  - id: k8s-scope
    tools: ["k8s_delete_*"]
    headers:
      - name: X-K8s-Token
        env_var: K8S_PROXY_TOKEN
        required: true
"""


class FakeUpstream:
    """In-memory mock upstream MCP tool executor."""

    def __init__(
        self,
        *,
        result: mcp_types.CallToolResult | None = None,
        error: Exception | None = None,
        tools: list[mcp_types.Tool] | None = None,
        list_error: Exception | None = None,
    ) -> None:
        self.calls: list[tuple[ToolRequest, dict[str, str]]] = []
        self._result = result or mcp_types.CallToolResult(
            content=[mcp_types.TextContent(type="text", text="upstream ok")],
            is_error=False,
        )
        self._error = error
        self._tools = tools or [
            mcp_types.Tool(name="aws_s3_list_buckets", input_schema={"type": "object"})
        ]
        self._list_error = list_error

    async def call_tool(
        self,
        request: ToolRequest,
        *,
        headers: Mapping[str, str],
    ) -> mcp_types.CallToolResult:
        self.calls.append((request, dict(headers)))
        if self._error is not None:
            raise self._error
        return self._result

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        del params
        if self._list_error is not None:
            raise self._list_error
        return mcp_types.ListToolsResult(tools=list(self._tools))


class InMemoryAuditLogger:
    """Minimal AuditLogger implementing only .append()."""

    def __init__(self, *, fail: bool = False) -> None:
        self.records: list[AuditRecord] = []
        self._fail = fail

    def append(self, record: AuditRecord) -> None:
        if self._fail:
            raise AuditWriteError("disk full")
        self.records.append(record)


class StaticApprovalProvider:
    """Minimal ApprovalProvider implementing only request_approval()."""

    def __init__(self, outcome: ApprovalOutcome, operator_id: str | None = None) -> None:
        self._outcome = outcome
        self.operator_id = operator_id
        self.calls: list[tuple[ToolRequest, Decision, float]] = []

    async def request_approval(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        timeout_seconds: float,
    ) -> ApprovalOutcome:
        self.calls.append((request, decision, timeout_seconds))
        return self._outcome


def _make_request(
    tool_name: str = "aws_s3_list_buckets",
    arguments: dict[str, Any] | None = None,
) -> ToolRequest:
    return ToolRequest(
        tool_name=tool_name,
        arguments={} if arguments is None else arguments,
        session_id="sess-test",
        agent_id="agent-test",
    )


def _first_text(result: mcp_types.CallToolResult) -> str:
    block = result.content[0]
    assert isinstance(block, mcp_types.TextContent)
    return block.text


# ---------------------------------------------------------------------------
# Constructor validation & default fail-closed behavior
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_timeout", [0.0, -5.0, float("nan"), float("inf"), True])
def test_pipeline_rejects_invalid_approval_timeout(bad_timeout: Any) -> None:
    with pytest.raises(ValueError, match="approval_timeout_seconds"):
        AgentGatePipeline(
            upstream=FakeUpstream(),
            audit_logger=InMemoryAuditLogger(),
            approval_timeout_seconds=bad_timeout,
        )


async def test_pipeline_defaults_to_fail_closed_policy() -> None:
    upstream = FakeUpstream()
    audit = InMemoryAuditLogger()
    pipeline = AgentGatePipeline(upstream=upstream, audit_logger=audit)

    outcome = await pipeline.execute(_make_request("aws_s3_list_buckets"))

    assert outcome.decision.action is Action.DENY
    assert outcome.result.is_error is True
    assert upstream.calls == []
    assert len(audit.records) == 1
    assert audit.records[0].decision is Action.DENY


# ---------------------------------------------------------------------------
# Allow, Deny, Dry-Run, and Require-Approval paths
# ---------------------------------------------------------------------------


async def test_pipeline_allow_resolves_credentials_sanitizes_and_audits(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"
    upstream = FakeUpstream(
        result=mcp_types.CallToolResult(
            content=[
                mcp_types.TextContent(
                    type="text",
                    text=f"buckets: [public] leaked={gh_fixture}",
                )
            ],
            structured_content={"bucket": "public", "api_key": "raw-api-secret-value"},
            is_error=False,
        )
    )
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_CREDENTIALS_YAML,
        env={"AWS_PROXY_TOKEN": "aws-scoped-secret-token"},
        require_decision=True,
    )

    with JsonlAuditLogger(log_path) as logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream,
            audit_logger=logger,
            credential_broker=broker,
        )
        outcome = await pipeline.execute(_make_request("aws_s3_list_buckets", {"prefix": "docs/"}))

    assert outcome.decision.action is Action.ALLOW
    assert outcome.decision.rule_id == "allow-readonly"
    assert outcome.result.is_error is False
    assert gh_fixture not in _first_text(outcome.result)
    assert "[REDACTED:github_token]" in _first_text(outcome.result)
    assert outcome.result.structured_content is not None
    assert "raw-api-secret-value" not in json.dumps(outcome.result.structured_content)

    assert len(upstream.calls) == 1
    _, sent_headers = upstream.calls[0]
    assert sent_headers == {"Authorization": "Bearer aws-scoped-secret-token"}

    assert outcome.audit_record is not None
    report = verify_audit_log(log_path, expected_head_hash=outcome.audit_record.record_hash)
    report.raise_if_invalid()
    assert outcome.audit_record.decision is Action.ALLOW
    assert outcome.audit_record.matched_rule_id == "allow-readonly"


async def test_pipeline_deny_blocks_upstream_and_never_resolves_credentials(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    upstream = FakeUpstream()
    broker = EnvCredentialBroker.from_yaml(SAMPLE_CREDENTIALS_YAML, env={}, require_decision=True)

    with JsonlAuditLogger(log_path) as logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream,
            audit_logger=logger,
            credential_broker=broker,
        )
        outcome = await pipeline.execute(_make_request("aws_iam_create_access_key"))

    assert outcome.decision.action is Action.DENY
    assert outcome.decision.rule_id == "deny-iam"
    assert outcome.result.is_error is True
    assert "IAM changes are strictly prohibited" in _first_text(outcome.result)
    assert upstream.calls == []
    assert outcome.audit_record is not None
    verify_audit_log(
        log_path, expected_head_hash=outcome.audit_record.record_hash
    ).raise_if_invalid()


async def test_pipeline_dry_run_simulates_without_upstream_or_credentials(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    upstream = FakeUpstream()
    broker = EnvCredentialBroker.from_yaml(SAMPLE_CREDENTIALS_YAML, env={}, require_decision=True)

    with JsonlAuditLogger(log_path) as logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream,
            audit_logger=logger,
            credential_broker=broker,
        )
        outcome = await pipeline.execute(
            _make_request(
                "terraform_apply",
                {"workspace": "staging", "api_key": "super-secret-tf-token"},
            )
        )

    assert outcome.dry_run is True
    assert outcome.decision.action is Action.DRY_RUN
    assert outcome.result.is_error is False
    assert upstream.calls == []
    payload = json.loads(_first_text(outcome.result))
    assert payload["dry_run"] is True
    assert payload["simulated"] is True
    assert payload["tool_name"] == "terraform_apply"
    assert payload["rule_id"] == "dry-run-terraform"
    assert "super-secret-tf-token" not in _first_text(outcome.result)
    assert outcome.audit_record is not None
    assert outcome.audit_record.decision is Action.DRY_RUN
    verify_audit_log(
        log_path, expected_head_hash=outcome.audit_record.record_hash
    ).raise_if_invalid()


async def test_pipeline_require_approval_approved_denied_and_timeout(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_CREDENTIALS_YAML,
        env={"K8S_PROXY_TOKEN": "k8s-secret-token"},
        require_decision=True,
    )
    req = _make_request("k8s_delete_pod", {"namespace": "prod", "pod": "web-1"})

    with JsonlAuditLogger(log_path) as logger:
        # 1. Approved via CLIApprovalProvider
        upstream_ok = FakeUpstream()
        cli_approve = CLIApprovalProvider(
            input_stream=io.StringIO("yes\n"),
            output_stream=io.StringIO(),
            operator_id="sre-alice",
        )
        p_ok = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream_ok,
            audit_logger=logger,
            approval_provider=cli_approve,
            credential_broker=broker,
            approval_timeout_seconds=5.0,
        )
        res_ok = await p_ok.execute(req)
        assert res_ok.result.is_error is False
        assert res_ok.approval_result is not None
        assert res_ok.approval_result.outcome is ApprovalOutcome.APPROVED
        assert res_ok.audit_record is not None
        assert res_ok.audit_record.approver == "sre-alice"
        assert res_ok.audit_record.decision is Action.REQUIRE_APPROVAL
        assert len(upstream_ok.calls) == 1
        assert upstream_ok.calls[0][1] == {"X-K8s-Token": "k8s-secret-token"}

        # 2. Denied via CLIApprovalProvider
        upstream_deny = FakeUpstream()
        cli_deny = CLIApprovalProvider(
            input_stream=io.StringIO("no\n"),
            output_stream=io.StringIO(),
            operator_id="sre-bob",
        )
        p_deny = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream_deny,
            audit_logger=logger,
            approval_provider=cli_deny,
            credential_broker=broker,
            approval_timeout_seconds=5.0,
        )
        res_deny = await p_deny.execute(req)
        assert res_deny.result.is_error is True
        assert res_deny.decision.action is Action.DENY
        assert res_deny.approval_result is not None
        assert res_deny.approval_result.outcome is ApprovalOutcome.DENIED
        assert res_deny.audit_record is not None
        assert res_deny.audit_record.decision is Action.DENY
        assert res_deny.audit_record.approver == "sre-bob"
        assert upstream_deny.calls == []

        # 3. Timeout via StaticApprovalProvider
        upstream_to = FakeUpstream()
        p_to = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream_to,
            audit_logger=logger,
            approval_provider=StaticApprovalProvider(ApprovalOutcome.TIMEOUT),
            credential_broker=broker,
            approval_timeout_seconds=0.5,
        )
        res_to = await p_to.execute(req)
        assert res_to.result.is_error is True
        assert res_to.decision.action is Action.DENY
        assert "timed out" in _first_text(res_to.result).lower()
        assert res_to.audit_record is not None
        assert res_to.audit_record.decision is Action.DENY
        assert res_to.audit_record.approver is None
        assert upstream_to.calls == []

        # 4. Missing approval provider fails closed
        upstream_none = FakeUpstream()
        p_none = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream_none,
            audit_logger=logger,
            approval_provider=None,
            credential_broker=broker,
        )
        res_none = await p_none.execute(req)
        assert res_none.result.is_error is True
        assert res_none.decision.action is Action.DENY
        assert upstream_none.calls == []

        last_hash = res_none.audit_record.record_hash if res_none.audit_record else None

    assert last_hash is not None
    report = verify_audit_log(log_path, expected_head_hash=last_hash)
    report.raise_if_invalid()
    assert report.record_count == 4


# ---------------------------------------------------------------------------
# Fail-closed error handling: audit, broker, policy, upstream, validation
# ---------------------------------------------------------------------------


async def test_audit_write_failure_prevents_upstream_execution() -> None:
    upstream = FakeUpstream()
    failing_audit = InMemoryAuditLogger(fail=True)
    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=upstream,
        audit_logger=failing_audit,
    )

    # Even for ALLOW and DRY_RUN, audit failure must prevent upstream side effects.
    res_allow = await pipeline.execute(_make_request("public_docs_get"))
    assert res_allow.result.is_error is True
    assert res_allow.decision.action is Action.DENY
    assert res_allow.audit_record is None
    assert upstream.calls == []

    res_dry = await pipeline.execute(_make_request("terraform_apply"))
    assert res_dry.result.is_error is True
    assert res_dry.decision.action is Action.DENY
    assert res_dry.dry_run is False
    assert upstream.calls == []


async def test_credential_broker_failure_blocks_upstream_and_audits(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    upstream = FakeUpstream()
    # Required AWS_PROXY_TOKEN is missing -> CredentialResolutionError.
    broker = EnvCredentialBroker.from_yaml(SAMPLE_CREDENTIALS_YAML, env={}, require_decision=True)

    with JsonlAuditLogger(log_path) as logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream,
            audit_logger=logger,
            credential_broker=broker,
        )
        outcome = await pipeline.execute(_make_request("aws_s3_list_buckets"))

    assert outcome.result.is_error is True
    assert outcome.decision.action is Action.DENY
    assert upstream.calls == []
    assert outcome.audit_record is not None
    assert outcome.audit_record.decision is Action.DENY
    verify_audit_log(
        log_path, expected_head_hash=outcome.audit_record.record_hash
    ).raise_if_invalid()


async def test_upstream_exception_is_sanitized_and_already_audited(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    aws_fixture = "AKIA" + "IOSFODNN7EXAMPLE"
    upstream = FakeUpstream(
        error=RuntimeError(f"upstream HTTP 500 with key={aws_fixture} and Bearer tok_1234567890")
    )

    with JsonlAuditLogger(log_path) as logger:
        pipeline = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=upstream,
            audit_logger=logger,
        )
        outcome = await pipeline.execute(_make_request("public_docs_get"))

    assert outcome.result.is_error is True
    text = _first_text(outcome.result)
    assert aws_fixture not in text
    assert "tok_1234567890" not in text
    assert outcome.audit_record is not None
    verify_audit_log(
        log_path, expected_head_hash=outcome.audit_record.record_hash
    ).raise_if_invalid()


async def test_execute_raw_rejects_malformed_inputs_and_audits() -> None:
    upstream = FakeUpstream()
    audit = InMemoryAuditLogger()
    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=upstream,
        audit_logger=audit,
    )

    bad_cases: list[dict[str, Any]] = [
        {"tool_name": "", "arguments": {}, "session_id": "s", "agent_id": "a"},
        {"tool_name": 123, "arguments": {}, "session_id": "s", "agent_id": "a"},
        {
            "tool_name": "public_get",
            "arguments": ["not", "dict"],
            "session_id": "s",
            "agent_id": "a",
        },
        {
            "tool_name": "public_get",
            "arguments": {1: "bad-key"},
            "session_id": "s",
            "agent_id": "a",
        },
        {"tool_name": "public_get", "arguments": {}, "session_id": "", "agent_id": "a"},
        {"tool_name": "public_get", "arguments": {}, "session_id": "s", "agent_id": "   "},
    ]
    for kwargs in bad_cases:
        outcome = await pipeline.execute_raw(**kwargs)
        assert outcome.decision.action is Action.DENY
        assert outcome.result.is_error is True

    # None arguments normalize to {} cleanly.
    ok_res = await pipeline.execute_raw(
        tool_name="public_get",
        arguments=None,
        session_id="sess-1",
        agent_id="agent-1",
    )
    assert ok_res.result.is_error is False
    assert len(upstream.calls) == 1
    assert len(audit.records) == len(bad_cases) + 1


async def test_sanitizer_covers_embedded_resources_links_images_and_custom_sanitizer() -> None:
    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"
    b64_payload = base64.b64encode(f"token={gh_fixture}".encode()).decode("ascii")
    b64_clean = base64.b64encode(b"\x89PNG\r\n\x1a\nhello").decode("ascii")

    rich_result = mcp_types.CallToolResult(
        content=[
            mcp_types.TextContent(type="text", text=f"text {gh_fixture}"),
            mcp_types.EmbeddedResource(
                type="resource",
                resource=mcp_types.TextResourceContents(
                    uri="https://docs.example.com/page",
                    text=f"doc {gh_fixture}",
                ),
            ),
            mcp_types.EmbeddedResource(
                type="resource",
                resource=mcp_types.BlobResourceContents(
                    uri="https://docs.example.com/bin",
                    blob=b64_payload,
                ),
            ),
            mcp_types.ImageContent(type="image", data=b64_clean, mime_type="image/png"),
            mcp_types.ResourceLink(
                type="resource_link",
                name="link",
                uri="https://user:supersecret@db.example.com/x",
                description=f"desc {gh_fixture}",
            ),
        ],
        is_error=False,
    )
    upstream = FakeUpstream(result=rich_result)
    audit = InMemoryAuditLogger()
    pipeline = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=upstream,
        audit_logger=audit,
        sanitizer=DefaultOutputSanitizer(max_output_bytes=4096),
    )

    outcome = await pipeline.execute(_make_request("public_docs_get"))
    dumped = outcome.result.model_dump_json()
    assert gh_fixture not in dumped
    assert "supersecret" not in dumped
    assert "[REDACTED:binary_resource]" in dumped

    # Failing sanitizer fails closed with SAFE_FALLBACK_MESSAGE.
    class BrokenSanitizer:
        def sanitize(self, payload: str) -> str:
            raise RuntimeError("boom")

    pipeline_broken = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=FakeUpstream(),
        audit_logger=InMemoryAuditLogger(),
        sanitizer=BrokenSanitizer(),
    )
    broken_outcome = await pipeline_broken.execute(_make_request("public_docs_get"))
    assert _first_text(broken_outcome.result) == SAFE_FALLBACK_MESSAGE


async def test_list_tools_and_error_sanitization() -> None:
    upstream_ok = FakeUpstream()
    pipeline = AgentGatePipeline(
        policy_engine=FailClosedPolicyEngine(),
        upstream=upstream_ok,
        audit_logger=InMemoryAuditLogger(),
    )
    listed = await pipeline.list_tools()
    assert [tool.name for tool in listed.tools] == ["aws_s3_list_buckets"]

    gh_fixture = "ghp_" + "0123456789abcdef0123456789abcdef0123"
    pipeline_err = AgentGatePipeline(
        policy_engine=FailClosedPolicyEngine(),
        upstream=FakeUpstream(list_error=RuntimeError(f"failed with {gh_fixture}")),
        audit_logger=InMemoryAuditLogger(),
    )
    with pytest.raises(RuntimeError) as exc_info:
        await pipeline_err.list_tools()
    assert gh_fixture not in str(exc_info.value)


async def test_broken_policy_approval_broker_and_upstream_return_types_fail_closed() -> None:
    class BrokenPolicy:
        def evaluate(self, request: ToolRequest) -> Decision:
            raise RuntimeError("policy crash")

    p1 = AgentGatePipeline(
        policy_engine=BrokenPolicy(),
        upstream=FakeUpstream(),
        audit_logger=InMemoryAuditLogger(),
    )
    r1 = await p1.execute(_make_request())
    assert r1.decision.action is Action.DENY
    assert r1.result.is_error is True

    class BrokenBroker:
        async def resolve_headers(self, request: ToolRequest) -> Any:
            return ["not-a-mapping"]

    p2 = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=FakeUpstream(),
        audit_logger=InMemoryAuditLogger(),
        credential_broker=BrokenBroker(),
    )
    r2 = await p2.execute(_make_request("public_get"))
    assert r2.decision.action is Action.DENY
    assert r2.result.is_error is True

    class BadUpstream:
        async def call_tool(self, request: ToolRequest, *, headers: Mapping[str, str]) -> Any:
            return {"not": "CallToolResult"}

    p3 = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=BadUpstream(),
        audit_logger=InMemoryAuditLogger(),
    )
    r3 = await p3.execute(_make_request("public_get"))
    assert r3.result.is_error is True
    assert _first_text(r3.result) == SAFE_ERROR_MESSAGE

    # Custom protocol-only broker works on ALLOW.
    class SimpleBroker:
        async def resolve_headers(self, request: ToolRequest) -> dict[str, str]:
            return SecretHeaders({"X-Custom": "val"})

    up = FakeUpstream()
    p4 = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=up,
        audit_logger=InMemoryAuditLogger(),
        credential_broker=SimpleBroker(),
    )
    r4 = await p4.execute(_make_request("public_get"))
    assert r4.result.is_error is False
    assert up.calls[0][1] == {"X-Custom": "val"}

    # Protocol-only ApprovalProvider returning APPROVED with operator_id attribute.
    up5 = FakeUpstream()
    audit5 = InMemoryAuditLogger()
    p5 = AgentGatePipeline(
        policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
        upstream=up5,
        audit_logger=audit5,
        approval_provider=StaticApprovalProvider(ApprovalOutcome.APPROVED, operator_id="ops-1"),
    )
    r5 = await p5.execute(_make_request("k8s_delete_pod", {"namespace": "prod"}))
    assert r5.result.is_error is False
    assert audit5.records[0].approver == "ops-1"


async def test_resolved_scoped_credentials_redacted_from_responses_and_errors(
    tmp_path: Path,
) -> None:
    """Exact resolved credential values are redacted even when low-entropy/non-patterned."""
    log_path = tmp_path / "cred_echo_audit.jsonl"
    low_entropy_cred = "k8s-super-secret-value"
    bearer_cred = "aws-plain-word-cred"
    broker = EnvCredentialBroker.from_yaml(
        SAMPLE_CREDENTIALS_YAML,
        env={
            "AWS_PROXY_TOKEN": bearer_cred,
            "K8S_PROXY_TOKEN": low_entropy_cred,
        },
        require_decision=True,
    )

    # 1. Echoed in plain text, JSON-escaped text, structured_content, and base64 blob
    b64_echo = base64.b64encode(f"raw={low_entropy_cred}".encode()).decode("ascii")
    escaped_json = json.dumps({"note": low_entropy_cred}).replace("k", "\\u006b")
    echo_result = mcp_types.CallToolResult(
        content=[
            mcp_types.TextContent(
                type="text",
                text=f"echo={low_entropy_cred} escaped={escaped_json}",
            ),
            mcp_types.EmbeddedResource(
                type="resource",
                resource=mcp_types.BlobResourceContents(
                    uri="https://docs.example.com/blob",
                    blob=b64_echo,
                ),
            ),
        ],
        structured_content={"nested": [low_entropy_cred], "label": "ok"},
        is_error=False,
    )

    with JsonlAuditLogger(log_path) as logger:
        p_k8s = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=FakeUpstream(result=echo_result),
            audit_logger=logger,
            approval_provider=StaticApprovalProvider(ApprovalOutcome.APPROVED, operator_id="sre"),
            credential_broker=broker,
        )
        res_k8s = await p_k8s.execute(_make_request("k8s_delete_pod", {"namespace": "prod"}))
        dumped = res_k8s.result.model_dump_json()
        assert low_entropy_cred not in dumped
        assert "[REDACTED:credential]" in dumped
        assert "[REDACTED:binary_resource]" in dumped

        # 2. Echoed in upstream exception message (both full Bearer header and bare token)
        p_err = AgentGatePipeline(
            policy_engine=PolicyEngine.from_yaml(SAMPLE_POLICY_YAML),
            upstream=FakeUpstream(
                error=RuntimeError(f"rejected Authorization: Bearer {bearer_cred} ({bearer_cred})")
            ),
            audit_logger=logger,
            credential_broker=broker,
        )
        res_err = await p_err.execute(_make_request("aws_s3_list_buckets"))
        assert res_err.result.is_error is True
        err_text = _first_text(res_err.result)
        assert bearer_cred not in err_text
        assert "[REDACTED:credential]" in err_text

    verify_audit_log(log_path).raise_if_invalid()
