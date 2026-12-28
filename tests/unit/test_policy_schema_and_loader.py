"""Unit tests for policy schema validation and safe YAML policy loading."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from agentgate import Action, ToolRequest
from agentgate.policy import (
    FailClosedPolicyEngine,
    PolicyDocument,
    PolicyEngine,
    PolicyLoadError,
    PolicyRule,
    PolicyValidationError,
    RuleConditions,
    load_evaluator_fail_closed,
    load_policy,
    parse_evaluator_fail_closed,
    parse_policy_yaml,
)


def test_starter_policy_loads_cleanly() -> None:
    doc = load_policy(Path("examples/policies/starter-policy.yaml"))
    assert doc.version == "1"
    assert doc.default_action is Action.DENY
    assert [rule.id for rule in doc.rules] == [
        "allow-readonly-cloud",
        "approve-destructive-k8s",
        "block-iam-escalation",
        "block-ssrf-private-ips",
    ]


def test_policy_document_defaults_to_deny() -> None:
    doc = PolicyDocument()
    assert doc.version == "1"
    assert doc.default_action is Action.DENY
    assert doc.rules == []


@pytest.mark.parametrize(
    "bad_default",
    [Action.ALLOW, Action.DRY_RUN, Action.REQUIRE_APPROVAL],
)
def test_policy_document_rejects_non_deny_default_action(bad_default: Action) -> None:
    with pytest.raises(ValidationError, match="default_action"):
        PolicyDocument(default_action=bad_default)


def test_extra_fields_are_forbidden_across_all_schema_models() -> None:
    with pytest.raises(ValidationError):
        PolicyDocument.model_validate({"version": "1", "unknown_top": True})

    with pytest.raises(ValidationError):
        PolicyRule.model_validate(
            {
                "id": "r1",
                "tools": ["aws_s3_list*"],
                "action": "allow",
                "bypass": True,
            }
        )

    with pytest.raises(ValidationError):
        RuleConditions.model_validate({"unknown_condition": {"foo": "bar"}})


def test_duplicate_rule_ids_are_rejected() -> None:
    yaml_text = """
version: "1"
rules:
  - id: duplicate-id
    tools: ["aws_s3_list*"]
    action: allow
  - id: duplicate-id
    tools: ["k8s_get_*"]
    action: deny
"""
    with pytest.raises(PolicyValidationError, match="Duplicate rule id 'duplicate-id'"):
        parse_policy_yaml(yaml_text)


def test_rule_validation_edge_cases() -> None:
    with pytest.raises(ValidationError, match="whitespace"):
        PolicyRule(id=" padded-id ", tools=["tool_a"], action=Action.ALLOW)

    with pytest.raises(ValidationError, match="reason"):
        PolicyRule(id="r1", tools=["tool_a"], action=Action.DENY, reason="   ")

    with pytest.raises(ValidationError, match="explicit 'conditions' block"):
        PolicyRule(id="r1", tools=["tool_a"], action=Action.ALLOW, conditions=RuleConditions())

    with pytest.raises(ValidationError, match="only valid on rules with action 'deny'"):
        PolicyRule(
            id="bad-cidr-allow",
            tools=["http_fetch"],
            conditions=RuleConditions(arg_blocks_cidr={"url": ["10.0.0.0/8"]}),
            action=Action.ALLOW,
        )


@pytest.mark.parametrize(
    "bad_glob",
    ["", "../escape*", "tool/name", "tool name", "tool+name", "tool[ab]"],
)
def test_invalid_tool_globs_are_rejected(bad_glob: str) -> None:
    with pytest.raises(ValidationError, match="Invalid tool glob"):
        PolicyRule(id="r1", tools=[bad_glob], action=Action.ALLOW)


def test_rule_conditions_validation_errors() -> None:
    cond = RuleConditions(allowed_args=None, required_args=None, arg_matches={"env": "^dev$"})
    assert cond.allowed_args is None

    with pytest.raises(ValidationError, match="non-empty"):
        RuleConditions(arg_matches={"": "^prod$"})

    with pytest.raises(ValidationError, match="non-empty"):
        RuleConditions(arg_matches={" env ": "^prod$"})

    with pytest.raises(ValidationError, match="must not be empty"):
        RuleConditions(arg_matches={"env": ""})

    with pytest.raises(ValidationError, match="maximum length"):
        RuleConditions(arg_matches={"env": "a" * 2049})

    with pytest.raises(ValidationError, match="Invalid regex"):
        RuleConditions(arg_matches={"env": "[unclosed("})

    with pytest.raises(ValidationError, match="non-empty"):
        RuleConditions(arg_blocks_cidr={"": ["10.0.0.0/8"]})

    with pytest.raises(ValidationError, match="must not be empty"):
        RuleConditions(arg_blocks_cidr={"url": []})

    with pytest.raises(ValidationError, match="Invalid CIDR"):
        RuleConditions(arg_blocks_cidr={"url": ["169.254.169.254"]})

    with pytest.raises(ValidationError, match="Invalid CIDR"):
        RuleConditions(arg_blocks_cidr={"url": [" 10.0.0.0/8 "]})

    with pytest.raises(ValidationError, match="Invalid CIDR"):
        RuleConditions(arg_blocks_cidr={"url": ["10.0.0.1/8"]})

    with pytest.raises(ValidationError, match="non-empty"):
        RuleConditions(arg_path_prefixes={"": ["/workspace"]})

    with pytest.raises(ValidationError, match="must not be empty"):
        RuleConditions(arg_path_prefixes={"path": []})

    with pytest.raises(ValidationError, match="absolute POSIX path"):
        RuleConditions(arg_path_prefixes={"path": ["relative/dir"]})

    with pytest.raises(ValidationError, match="backslashes and '\\.\\.' traversal"):
        RuleConditions(arg_path_prefixes={"path": ["/workspace/../etc"]})

    with pytest.raises(ValidationError, match="backslashes and '\\.\\.' traversal"):
        RuleConditions(arg_path_prefixes={"path": ["/workspace\\sub"]})

    with pytest.raises(ValidationError, match="must be valid"):
        RuleConditions(allowed_args=[""])

    with pytest.raises(ValidationError, match="Duplicate argument name"):
        RuleConditions(allowed_args=["region", "region"])

    with pytest.raises(ValidationError, match="not present in 'allowed_args'"):
        RuleConditions(allowed_args=["region"], required_args=["region", "bucket"])


def test_yaml_loader_rejects_malformed_and_hostile_yaml(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError, match="non-empty string"):
        parse_policy_yaml("   \n  ")

    with pytest.raises(PolicyLoadError, match="Failed to parse policy YAML"):
        parse_policy_yaml("version: '1'\nrules: [unclosed")

    with pytest.raises(PolicyLoadError, match="single YAML policy document"):
        parse_policy_yaml("version: '1'\n---\nversion: '1'\n")

    with pytest.raises(PolicyLoadError, match="Duplicate YAML key 'default_action'"):
        parse_policy_yaml("version: '1'\ndefault_action: deny\ndefault_action: allow\n")

    dup_in_seq = """
version: "1"
rules:
  - id: r1
    tools: ["tool_a"]
    action: deny
    action: allow
"""
    with pytest.raises(PolicyLoadError, match="Duplicate YAML key 'action'"):
        parse_policy_yaml(dup_in_seq)

    unsafe_tag_yaml = """
version: "1"
rules: !!python/object/apply:os.system ["echo unsafe"]
"""
    with pytest.raises(PolicyLoadError, match="Failed to deserialize policy YAML"):
        parse_policy_yaml(unsafe_tag_yaml)

    with pytest.raises(PolicyValidationError, match="key-value mapping"):
        parse_policy_yaml("- item1\n- item2\n")

    with pytest.raises(PolicyLoadError, match="Unable to read policy file"):
        load_policy(tmp_path / "does-not-exist.yaml")

    bad_utf8_file = tmp_path / "bad.yaml"
    bad_utf8_file.write_bytes(b"\xff\xfe\x00\x81")
    with pytest.raises(PolicyLoadError, match="Unable to read policy file"):
        load_policy(bad_utf8_file)


def test_fail_closed_evaluator_loaders(tmp_path: Path) -> None:
    req = ToolRequest(
        tool_name="aws_s3_list_buckets",
        arguments={},
        session_id="s1",
        agent_id="a1",
    )

    valid_eval = load_evaluator_fail_closed("examples/policies/starter-policy.yaml")
    assert isinstance(valid_eval, PolicyEngine)
    assert valid_eval.evaluate(req).action is Action.ALLOW

    broken_file_eval = load_evaluator_fail_closed(tmp_path / "missing.yaml")
    assert isinstance(broken_file_eval, FailClosedPolicyEngine)
    decision = broken_file_eval.evaluate(req)
    assert decision.action is Action.DENY
    assert decision.rule_id is None

    valid_str_eval = parse_evaluator_fail_closed(
        'version: "1"\nrules:\n  - id: r1\n    tools: ["aws_s3_list*"]\n    action: allow\n'
    )
    assert isinstance(valid_str_eval, PolicyEngine)
    assert valid_str_eval.evaluate(req).action is Action.ALLOW

    broken_str_eval = parse_evaluator_fail_closed("version: '999'\n")
    assert isinstance(broken_str_eval, FailClosedPolicyEngine)
    assert broken_str_eval.evaluate(req).action is Action.DENY
