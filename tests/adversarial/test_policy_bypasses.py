"""Adversarial bypass tests targeting glob, regex, SSRF, and path traversal controls."""

from __future__ import annotations

import pytest

from agentgate import Action, ToolRequest
from agentgate.policy import PolicyEngine

_ADVERSARIAL_POLICY = """
version: "1"
default_action: deny

rules:
  - id: allow-readonly-s3
    tools: ["aws_s3_list*"]
    action: allow

  - id: allow-http-fetch
    tools: ["http_fetch"]
    action: allow

  - id: approve-prod-k8s
    tools: ["k8s_delete_*"]
    conditions:
      arg_matches:
        namespace: "^(prod|production)$"
    action: require_approval

  - id: block-ssrf-targets
    tools: ["http_fetch"]
    conditions:
      arg_blocks_cidr:
        url: ["169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8"]
    action: deny
    reason: "SSRF blocked."
"""


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine.from_yaml(_ADVERSARIAL_POLICY)


@pytest.mark.parametrize(
    "hostile_tool_name",
    [
        "aws_s3_list_buckets/../aws_iam_create_access_key",
        "aws_s3_list/evil",
        "aws_s3_list\\evil",
        "AWS_S3_LIST_BUCKETS",
        "aws_s3_list_buckets\x00",
        "aws_s3_list_buckets ",
        "aws_iam_create_access_key",
    ],
)
def test_tool_glob_bypasses_fail_closed(engine: PolicyEngine, hostile_tool_name: str) -> None:
    req = ToolRequest(
        tool_name=hostile_tool_name,
        arguments={},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0251.0376.0251.0376/",
        "http://2852039166/",
        "http://[::1]:2379/v2/keys",
        "http://0177.0.0.1:6379/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://0.0.0.0/",
        "http://%31%36%39.%32%35%34.%31%36%39.%32%35%34/",
        "http://１６９.２５４.１６９.２５４/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google。internal/computeMetadata/v1/",
        "http://169。254。169。254/latest/meta-data/",
        "http://localhost。/admin",
        "http://169.254.169.254.nip.io/",
        "https://trusted.example.com@169.254.169.254/",
        "https://trusted.example.com%2f@169.254.169.254/",
        "gopher://127.0.0.1:6379/_FLUSHALL",
        "file:///etc/shadow",
    ],
)
def test_ssrf_bypasses_denied_even_with_preceding_allow_rule(
    engine: PolicyEngine,
    ssrf_url: str,
) -> None:
    req = ToolRequest(
        tool_name="http_fetch",
        arguments={"url": ssrf_url},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    decision = engine.evaluate(req)
    assert decision.action is Action.DENY
    assert decision.rule_id == "block-ssrf-targets"


@pytest.mark.parametrize(
    "traversal_arg",
    [
        "../../etc/passwd",
        "..\\..\\Users\\Administrator\\.aws\\credentials",
        "%2e%2e%2f%2e%2e%2f.env",
        "%252e%252e%252fsecrets.yaml",
        "．．／．．／.env",
        "..%c0%af.env",
        "bucket\x00/secret",
    ],
)
def test_path_traversal_and_null_byte_arguments_denied_on_allowed_tool(
    engine: PolicyEngine,
    traversal_arg: str,
) -> None:
    req = ToolRequest(
        tool_name="aws_s3_list_objects",
        arguments={"prefix": traversal_arg},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


@pytest.mark.parametrize(
    "obfuscated_prod",
    [
        "ｐｒｏｄ",
        "ｐｒｏｄｕｃｔｉｏｎ",
        "%70%72%6f%64",
        "%2570%2572%256f%2564",
    ],
)
def test_unicode_and_percent_encoded_namespace_cannot_evade_approval_gate(
    engine: PolicyEngine,
    obfuscated_prod: str,
) -> None:
    req = ToolRequest(
        tool_name="k8s_delete_deployment",
        arguments={"namespace": obfuscated_prod},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    decision = engine.evaluate(req)
    assert decision.action is Action.REQUIRE_APPROVAL
    assert decision.rule_id == "approve-prod-k8s"
