"""Unit tests for deterministic PolicyEngine evaluation and condition matching."""

from __future__ import annotations

from typing import Any

import pytest

from agentgate import Action, ToolRequest
from agentgate.policy import PolicyEngine


def _req(tool_name: str, **arguments: Any) -> ToolRequest:
    return ToolRequest(
        tool_name=tool_name,
        arguments=arguments,
        session_id="sess-unit",
        agent_id="agent-unit",
    )


def test_starter_policy_evaluates_all_rules_deterministically() -> None:
    engine = PolicyEngine.from_file("examples/policies/starter-policy.yaml")
    assert engine.document.version == "1"

    # Rule 1: allow-readonly-cloud
    for readonly_tool in ("aws_s3_list_buckets", "aws_ec2_describe_instances", "k8s_get_pods"):
        dec = engine.evaluate(_req(readonly_tool))
        assert dec.action is Action.ALLOW
        assert dec.rule_id == "allow-readonly-cloud"

    # Case-sensitive glob check (critical on Windows!)
    upper_dec = engine.evaluate(_req("AWS_S3_LIST_BUCKETS"))
    assert upper_dec.action is Action.DENY
    assert upper_dec.rule_id is None

    # Rule 2: approve-destructive-k8s
    prod_dec = engine.evaluate(_req("k8s_delete_pod", namespace="prod", name="api-0"))
    assert prod_dec.action is Action.REQUIRE_APPROVAL
    assert prod_dec.rule_id == "approve-destructive-k8s"
    assert prod_dec.reason == "Production Kubernetes mutations require human approval."

    production_dec = engine.evaluate(_req("k8s_apply_manifest", namespace="production"))
    assert production_dec.action is Action.REQUIRE_APPROVAL
    assert production_dec.rule_id == "approve-destructive-k8s"

    staging_dec = engine.evaluate(_req("k8s_delete_pod", namespace="staging"))
    assert staging_dec.action is Action.DENY
    assert staging_dec.rule_id is None

    missing_ns_dec = engine.evaluate(_req("k8s_delete_pod"))
    assert missing_ns_dec.action is Action.DENY
    assert missing_ns_dec.rule_id is None

    non_str_ns_dec = engine.evaluate(_req("k8s_delete_pod", namespace=123))
    assert non_str_ns_dec.action is Action.DENY
    assert non_str_ns_dec.rule_id is None

    # Rule 3: block-iam-escalation
    iam_dec = engine.evaluate(_req("aws_iam_create_access_key", user_name="admin"))
    assert iam_dec.action is Action.DENY
    assert iam_dec.rule_id == "block-iam-escalation"
    assert iam_dec.reason == "IAM privilege modification is prohibited for autonomous agents."

    iam_attach = engine.evaluate(_req("aws_iam_attach_role_policy"))
    assert iam_attach.action is Action.DENY
    assert iam_attach.rule_id == "block-iam-escalation"

    # Rule 4: block-ssrf-private-ips
    ssrf_dec = engine.evaluate(_req("http_fetch", url="http://169.254.169.254/latest/meta-data/"))
    assert ssrf_dec.action is Action.DENY
    assert ssrf_dec.rule_id == "block-ssrf-private-ips"
    assert ssrf_dec.reason == "Requests to cloud metadata or internal networks are blocked."

    # Public URL in starter-policy has no allow rule -> default deny (rule_id=None)
    public_dec = engine.evaluate(_req("http_fetch", url="https://api.github.com/repos"))
    assert public_dec.action is Action.DENY
    assert public_dec.rule_id is None

    # Unknown tool -> default deny
    unknown_dec = engine.evaluate(_req("unlisted_custom_tool"))
    assert unknown_dec.action is Action.DENY
    assert unknown_dec.rule_id is None


def test_explicit_deny_overrides_earlier_allow_and_supports_dry_run() -> None:
    policy_yaml = """
version: "1"
default_action: deny
rules:
  - id: allow-all-http
    tools: ["http_fetch"]
    action: allow

  - id: dry-run-terraform
    tools: ["terraform_apply_?"]
    action: dry_run

  - id: block-ssrf
    tools: ["http_fetch"]
    conditions:
      arg_blocks_cidr:
        url: ["169.254.169.254/32", "10.0.0.0/8", "127.0.0.0/8"]
    action: deny
    reason: "Blocked SSRF target."
"""
    engine = PolicyEngine.from_yaml(policy_yaml)

    safe_http = engine.evaluate(
        _req("http_fetch", url="https://api.example.com/v1/search?q=hello%20world")
    )
    assert safe_http.action is Action.ALLOW
    assert safe_http.rule_id == "allow-all-http"

    blocked_http = engine.evaluate(_req("http_fetch", url="http://10.42.0.5:8080/internal"))
    assert blocked_http.action is Action.DENY
    assert blocked_http.rule_id == "block-ssrf"

    missing_url_http = engine.evaluate(_req("http_fetch"))
    assert missing_url_http.action is Action.DENY
    assert missing_url_http.rule_id == "block-ssrf"

    tf_single = engine.evaluate(_req("terraform_apply_1"))
    assert tf_single.action is Action.DRY_RUN
    assert tf_single.rule_id == "dry-run-terraform"
    assert "dry_run" in tf_single.reason

    tf_multi = engine.evaluate(_req("terraform_apply_12"))
    assert tf_multi.action is Action.DENY
    assert tf_multi.rule_id is None


def test_arg_path_prefixes_and_allowed_required_args() -> None:
    policy_yaml = """
version: "1"
rules:
  - id: allow-sandbox-read
    tools: ["fs_read"]
    conditions:
      allowed_args: ["path", "encoding"]
      required_args: ["path"]
      arg_path_prefixes:
        path: ["/workspace/project", "/tmp/sandbox"]
    action: allow

  - id: allow-root-stat
    tools: ["fs_stat_root"]
    conditions:
      arg_path_prefixes:
        path: ["/"]
    action: allow
"""
    engine = PolicyEngine.from_yaml(policy_yaml)

    assert (
        engine.evaluate(_req("fs_read", path="/workspace/project/src/app.py")).action
        is Action.ALLOW
    )
    assert (
        engine.evaluate(_req("fs_read", path="/workspace/project", encoding="utf-8")).action
        is Action.ALLOW
    )
    assert engine.evaluate(_req("fs_stat_root", path="/etc/hosts")).action is Action.ALLOW

    # Sibling prefix confusion (/workspace/project vs /workspace/project-secrets)
    assert (
        engine.evaluate(_req("fs_read", path="/workspace/project-secrets/id_rsa")).action
        is Action.DENY
    )
    # Missing required arg
    assert engine.evaluate(_req("fs_read", encoding="utf-8")).action is Action.DENY
    # Unexpected extra arg
    assert (
        engine.evaluate(
            _req("fs_read", path="/workspace/project/a.txt", follow_symlinks=True)
        ).action
        is Action.DENY
    )
    # Missing arg checked directly by arg_path_prefixes when required_args is omitted
    assert engine.evaluate(_req("fs_stat_root")).action is Action.DENY
    # Non-string, relative, backslash, control-char, NFKC, and percent-encoded paths
    for bad_path in (
        123,
        "",
        "workspace/project/a.txt",
        "/workspace/project\\a.txt",
        "/workspace/project/\x01a.txt",
        "/workspace/project/ａ.txt",
        "/workspace/project/%61.txt",
    ):
        assert engine.evaluate(_req("fs_stat_root", path=bad_path)).action is Action.DENY


def test_asymmetric_regex_normalization_defeats_smuggling_and_evasion() -> None:
    policy_yaml = """
version: "1"
rules:
  - id: approve-prod
    tools: ["deploy_*"]
    conditions:
      arg_matches:
        env: "^prod$"
    action: require_approval

  - id: allow-dev
    tools: ["deploy_*"]
    conditions:
      arg_matches:
        env: "^(?:dev$|staging$)"
    action: allow
"""
    engine = PolicyEngine.from_yaml(policy_yaml)

    assert engine.evaluate(_req("deploy_app", env="dev")).action is Action.ALLOW
    assert engine.evaluate(_req("deploy_app", env="staging")).action is Action.ALLOW
    # Trailing newline '$' bypass attempt (including grouped/alternated '$') is rejected
    assert engine.evaluate(_req("deploy_app", env="dev\n")).action is Action.DENY
    assert engine.evaluate(_req("deploy_app", env="staging\n")).action is Action.DENY
    # Unicode fullwidth homoglyph on permissive allow rule is rejected
    assert engine.evaluate(_req("deploy_app", env="ｄｅｖ")).action is Action.DENY

    # Unicode fullwidth and URL-encoded evasion on restrictive require_approval rule still triggers!
    assert engine.evaluate(_req("deploy_app", env="ｐｒｏｄ")).action is Action.REQUIRE_APPROVAL
    assert engine.evaluate(_req("deploy_app", env="%70%72%6f%64")).action is Action.REQUIRE_APPROVAL
    # Over-encoded (>5 rounds) evasion payload is rejected fail-closed at global input validation
    over_encoded = "prod"
    for _ in range(6):
        over_encoded = "".join(f"%{ord(c):02x}" for c in over_encoded)
    assert engine.evaluate(_req("deploy_app", env=over_encoded)).action is Action.DENY


def test_combined_conditions_on_deny_rule_require_all_predicates() -> None:
    policy_yaml = """
version: "1"
rules:
  - id: allow-webhook
    tools: ["send_webhook"]
    action: allow

  - id: deny-internal-post
    tools: ["send_webhook"]
    conditions:
      arg_matches:
        method: "^POST$"
      arg_blocks_cidr:
        url: ["10.0.0.0/8"]
    action: deny
"""
    engine = PolicyEngine.from_yaml(policy_yaml)

    # POST to public host -> deny rule does NOT fire -> allowed
    assert (
        engine.evaluate(
            _req("send_webhook", method="POST", url="https://hooks.example.com/notify")
        ).action
        is Action.ALLOW
    )
    # GET to 10.0.0.1 -> method doesn't match POST -> deny rule does NOT fire
    assert (
        engine.evaluate(_req("send_webhook", method="GET", url="http://10.0.0.1/health")).action
        is Action.ALLOW
    )
    # POST to 10.0.0.1 -> both conditions match -> denied!
    dec = engine.evaluate(_req("send_webhook", method="POST", url="http://10.0.0.1/admin"))
    assert dec.action is Action.DENY
    assert dec.rule_id == "deny-internal-post"


def test_engine_internal_fail_closed_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    engine = PolicyEngine.from_yaml(
        'version: "1"\nrules:\n  - id: allow-all\n    tools: ["safe_*"]\n    action: allow\n'
    )

    # Runtime non-ToolRequest input fails closed
    bad_obj: Any = {"tool_name": "safe_tool"}
    dec_bad_req = engine.evaluate(bad_obj)
    assert dec_bad_req.action is Action.DENY
    assert dec_bad_req.rule_id is None

    # Unsafe tool name bypassing normal identifiers fails closed
    for unsafe_tool in ("../safe_tool", "safe_tool/../../etc", "safe tool", "safe\x00tool"):
        dec_tool = engine.evaluate(_req(unsafe_tool))
        assert dec_tool.action is Action.DENY
        assert dec_tool.rule_id is None

    # Deeply nested arguments (>16 levels) fail closed
    nested: Any = "leaf"
    for _ in range(18):
        nested = {"child": nested}
    assert engine.evaluate(_req("safe_tool", payload=nested)).action is Action.DENY

    # Valid list arguments pass recursive validation cleanly
    assert engine.evaluate(_req("safe_tool", items=["ok1", "ok2"])).action is Action.ALLOW

    # Non-finite floats, null bytes, bad keys, and non-JSON objects fail closed
    assert engine.evaluate(_req("safe_tool", score=float("nan"))).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", score=float("inf"))).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", text="hello\x00world")).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", text="hello%00world")).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", items=["ok", "../secret"])).action is Action.DENY
    assert (
        engine.evaluate(_req("safe_tool", meta={"nested": {"path": "..\\win.ini"}})).action
        is Action.DENY
    )
    assert engine.evaluate(_req("safe_tool", **{"bad\x01key": "val"})).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", **{"../key": "val"})).action is Action.DENY
    assert engine.evaluate(_req("safe_tool", custom=object())).action is Action.DENY

    # Simulated unexpected internal exception inside _evaluate_unsafe fails closed
    def _boom(_request: ToolRequest) -> Any:
        raise RuntimeError("unexpected internal failure")

    monkeypatch.setattr(engine, "_evaluate_unsafe", _boom)
    crash_dec = engine.evaluate(_req("safe_tool"))
    assert crash_dec.action is Action.DENY
    assert crash_dec.rule_id is None
    assert "internal error" in crash_dec.reason
