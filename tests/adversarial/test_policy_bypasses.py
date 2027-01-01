"""Adversarial bypass tests targeting glob, regex, SSRF, Unicode, and path controls."""

from __future__ import annotations

from typing import Any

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

  - id: allow-single-char-plan
    tools: ["terraform_plan_?"]
    action: allow

  - id: allow-scoped-bucket
    tools: ["s3_get_object"]
    conditions:
      required_args: ["bucket", "key"]
      allowed_args: ["bucket", "key"]
      arg_matches:
        bucket: "^company-public-[a-z0-9-]+$"
    action: allow

  - id: allow-staging-deploy
    tools: ["k8s_deploy"]
    conditions:
      arg_matches:
        namespace: "^staging$"
    action: allow

  - id: allow-workspace-files
    tools: ["fs_read_file"]
    conditions:
      arg_path_prefixes:
        path: ["/workspace/app"]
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
        url: ["169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"]
    action: deny
    reason: "SSRF blocked."

  - id: deny-destructive-override
    tools: ["aws_s3_list_admin*"]
    action: deny
    reason: "Explicit deny must beat preceding wildcard allow."
"""


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine.from_yaml(_ADVERSARIAL_POLICY)


# ---------------------------------------------------------------------------
# Unknown, unlisted, and shadowed tool names / glob bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "hostile_tool_name",
    [
        "aws_s3_list_buckets/../aws_iam_create_access_key",
        "aws_s3_list/evil",
        "aws_s3_list\\evil",
        "AWS_S3_LIST_BUCKETS",
        "Aws_S3_List_Buckets",
        "aws_s3_list_buckets\x00",
        "aws_s3_list_buckets\n",
        "aws_s3_list_buckets ",
        " aws_s3_list_buckets",
        "aws_s3_list_bu\u0441kets",  # Cyrillic 'с' homoglyph
        "\uff41\uff57\uff53_s3_list_buckets",  # Fullwidth 'aws'
        "aws_s3_list_buckets\u200b",  # Zero-width space
        "aws_s3_list_buckets\u202e",  # Unicode bidi override
        "shadow_aws_s3_list_buckets",
        "mcp:aws_s3_list_buckets",
        "aws_s3_list_admin_keys",  # Shadowed by explicit deny beating earlier wildcard allow
        "terraform_plan_",  # '?' requires 1 char, not 0
        "terraform_plan_ab",  # '?' requires 1 char, not 2
        "aws_iam_create_access_key",
        "unlisted_exec_tool",
    ],
)
def test_tool_glob_and_shadow_bypasses_fail_closed(
    engine: PolicyEngine,
    hostile_tool_name: str,
) -> None:
    req = ToolRequest(
        tool_name=hostile_tool_name,
        arguments={},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


# ---------------------------------------------------------------------------
# Regex, Unicode normalization, URL-encoding, and strict schema bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "obfuscated_staging",
    [
        "staging\n",
        "staging\nprod",
        "staging\r\n",
        "\uff53\uff54\uff41\uff47\uff49\uff4e\uff47",  # Fullwidth "staging"
        "\U0001d42c\U0001d42d\U0001d41a\U0001d420\U0001d422\U0001d427\U0001d420",  # Math bold
        "st\u0430ging",  # Cyrillic 'а' homoglyph
        "%73%74%61%67%69%6e%67",  # URL-encoded
        "staging ",
        "STAGING",
    ],
)
def test_permissive_regex_rejects_newline_homoglyph_and_encoding_smuggling(
    engine: PolicyEngine,
    obfuscated_staging: str,
) -> None:
    req = ToolRequest(
        tool_name="k8s_deploy",
        arguments={"namespace": obfuscated_staging},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


@pytest.mark.parametrize(
    "obfuscated_prod",
    [
        "\uff50\uff52\uff4f\uff44",  # Fullwidth "prod"
        "\uff50\uff52\uff4f\uff44\uff55\uff43\uff54\uff49\uff4f\uff4e",  # Fullwidth "production"
        "\U0001d429\U0001d42b\U0001d428\U0001d41d",  # Mathematical bold "prod"
        "%70%72%6f%64",  # Single URL-encoded
        "%2570%2572%256f%2564",  # Double URL-encoded
        "%252570%252572%25256f%252564",  # Triple URL-encoded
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


def test_excessive_percent_encoding_depth_fails_closed_to_deny(engine: PolicyEngine) -> None:
    req = ToolRequest(
        tool_name="k8s_delete_deployment",
        arguments={
            "namespace": "%25252525252570%25252525252572%2525252525256f%25252525252564",
        },
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


@pytest.mark.parametrize(
    "bad_arguments",
    [
        # Missing required arg 'key'
        {"bucket": "company-public-docs"},
        # Extra unexpected field injected alongside valid args
        {"bucket": "company-public-docs", "key": "a.txt", "acl": "public-read"},
        # Non-string type passed for regex-matched bucket arg
        {"bucket": ["company-public-docs"], "key": "a.txt"},
        {"bucket": {"name": "company-public-docs"}, "key": "a.txt"},
        {"bucket": 12345, "key": "a.txt"},
        {"bucket": None, "key": "a.txt"},
        # Trailing newline smuggling on permissive regex
        {"bucket": "company-public-docs\n", "key": "a.txt"},
    ],
)
def test_strict_argument_schema_and_non_string_regex_bypasses_denied(
    engine: PolicyEngine,
    bad_arguments: dict[str, Any],
) -> None:
    req = ToolRequest(
        tool_name="s3_get_object",
        arguments=bad_arguments,
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY


# ---------------------------------------------------------------------------
# Comprehensive SSRF payloads (IPv4/IPv6 loopback, IMDS, octal/hex/int, DNS rebinding)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "ssrf_url",
    [
        # Cloud metadata IPv4 & IPv6 (AWS IMDSv1/v2, ECS, AWS IMDSv6, GCP, link-local)
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://169.254.170.2/v2/credentials",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
        "http://[::169.254.169.254]/latest/meta-data/",
        "http://[fe80::1]/",
        "http://[fe80::1%25eth0]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://instance-data.ec2.internal/latest/meta-data/",
        "http://metadata/computeMetadata/v1/",
        # IPv4 & IPv6 loopback / unspecified
        "http://127.0.0.1:8080/admin",
        "http://127.0.0.2/internal",
        "http://127.255.255.254/",
        "http://127.1/",
        "http://127.0.1/",
        "http://0.0.0.0/",
        "http://0/",
        "http://[::1]:2379/v2/keys",
        "::1",
        "http://[0:0:0:0:0:0:0:1]:8080/",
        "http://[::]/",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:7f00:1]/admin",
        "http://[::127.0.0.1]/admin",
        # IPv6 transition mechanisms embedding blocked IPv4 (6to4, NAT64, Teredo)
        "http://[2002:a9fe:a9fe::1]/latest/meta-data/",
        "http://[2002:7f00:0001::1]/admin",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "http://[64:ff9b::127.0.0.1]/admin",
        "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/",  # Teredo -> 169.254.169.254
        # Octal, hex, integer, mixed-radix, and invalid-numeric IP encodings
        "http://0xa9fea9fe/latest/meta-data/",
        "http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
        "http://0251.0376.0251.0376/",
        "http://2852039166/",
        "http://0177.0.0.1:6379/",
        "http://0x7f.0.0.1/",
        "http://0x7f000001/",
        "http://2130706433/",
        "http://0177.1/",
        "http://0x7f.0x1/",
        "http://012.0.0.1/",  # 10.0.0.1 octal
        "http://0x0a000001/",  # 10.0.0.1 hex
        "http://167772161/",  # 10.0.0.1 integer
        "http://192.168.1.1/router",
        "http://08.0.0.1/",  # Invalid octal fails closed
        # URL-encoded, fullwidth, and IDNA separator tricks
        "http://%31%36%39.%32%35%34.%31%36%39.%32%35%34/",
        "http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/",
        "http://169\u3002254\u3002169\u3002254/latest/meta-data/",
        "http://metadata.google\u3002internal/computeMetadata/v1/",
        "http://localhost\u3002/admin",
        # DNS rebinding, localhost aliases, and dotless internal hostnames
        "http://localhost/admin",
        "http://api.localhost/admin",
        "http://localhost./admin",
        "http://169.254.169.254.nip.io/",
        "http://127.0.0.1.sslip.io/",
        "http://169-254-169-254.attacker.example/",
        "http://127-0-0-1.evil.example/",
        "http://rebind.rbndr.us/",
        "http://internal-redis:6379/",
        "http://kubernetes.default.svc.cluster.local/",
        # Authority confusion & non-HTTP(S) schemes
        "https://trusted.example.com@169.254.169.254/",
        "https://trusted.example.com%2f@169.254.169.254/",
        "http://trusted.example.com\\@169.254.169.254/",
        "gopher://127.0.0.1:6379/_FLUSHALL",
        "file:///etc/shadow",
        "ftp://169.254.169.254/",
        "dict://127.0.0.1:11211/stat",
        "data:text/plain,hello",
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
    "malformed_args",
    [
        {},  # Omitting url altogether must fail closed on arg_blocks_cidr
        {"url": ""},
        {"url": None},
        {"url": 2852039166},
        {"url": ["http://169.254.169.254/"]},
        {"url": "http://example.com/\r\nX-Injected: 1"},
    ],
)
def test_missing_or_malformed_cidr_argument_fails_closed(
    engine: PolicyEngine,
    malformed_args: dict[str, Any],
) -> None:
    req = ToolRequest(
        tool_name="http_fetch",
        arguments=malformed_args,
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    decision = engine.evaluate(req)
    assert decision.action is Action.DENY
    assert decision.rule_id == "block-ssrf-targets"


# ---------------------------------------------------------------------------
# Path traversal & prefix containment bypasses
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "traversal_arg",
    [
        "../../etc/passwd",
        "..\\..\\Users\\Administrator\\.aws\\credentials",
        "%2e%2e%2f%2e%2e%2f.env",
        "%252e%252e%252fsecrets.yaml",
        "%2525252525252e%2525252525252e/",  # Excessive encoding depth (>5 rounds)
        "\uff0e\uff0e\uff0f\uff0e\uff0e\uff0f.env",
        "..%c0%af.env",
        "..%c1%9c.env",
        "..%e0%80%af.env",
        "bucket\x00/secret",
        "bucket%00/secret",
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
    "hostile_path",
    [
        "/workspace/app/../../etc/passwd",
        "/workspace/app/../.env",
        "/workspace/app-secrets/private.key",  # Sibling prefix confusion
        "/workspace/app/sub/%2e%2e/%2e%2e/etc/shadow",
        "/workspace/app/%2e%2e/secret",
        "/workspace/app/config%2f..%2f..%2fetc/passwd",
        "workspace/app/config.yaml",  # Relative path
        "\\workspace\\app\\config.yaml",  # Backslash path
        "/workspace/app/\uff0e\uff0e/secret",  # Fullwidth dots
        "/workspace/app/file.txt\x00.png",
        "/workspace/app/file.txt\n",
        12345,  # Non-string
        None,
    ],
)
def test_path_prefix_containment_blocks_escape_and_sibling_confusion(
    engine: PolicyEngine,
    hostile_path: Any,
) -> None:
    req = ToolRequest(
        tool_name="fs_read_file",
        arguments={"path": hostile_path},
        session_id="sess-adv",
        agent_id="agent-adv",
    )
    assert engine.evaluate(req).action is Action.DENY
