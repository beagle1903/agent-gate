"""Unit tests for the AgentGate project scaffold and core invariants."""

from pathlib import Path

import yaml

from agentgate import Action, Decision, ToolRequest
from agentgate.approval import ApprovalOutcome
from agentgate.policy import FailClosedPolicyEngine


def test_decision_defaults_fail_closed() -> None:
    decision = Decision()
    assert decision.action is Action.DENY
    assert decision.rule_id is None


def test_fail_closed_policy_engine_denies_by_default() -> None:
    engine = FailClosedPolicyEngine()
    request = ToolRequest(
        tool_name="aws_s3_list_buckets",
        arguments={},
        session_id="sess-001",
        agent_id="agent-001",
    )

    decision = engine.evaluate(request)

    assert decision.action is Action.DENY
    assert decision.rule_id is None
    assert "aws_s3_list_buckets" in decision.reason


def test_approval_outcomes_cover_fail_closed_states() -> None:
    assert ApprovalOutcome.DENIED.value == "denied"
    assert ApprovalOutcome.TIMEOUT.value == "timeout"
    assert ApprovalOutcome.APPROVED.value == "approved"


def test_starter_policy_yaml_is_valid_and_default_deny() -> None:
    policy_path = Path("examples/policies/starter-policy.yaml")
    data = yaml.safe_load(policy_path.read_text(encoding="utf-8"))

    assert data["version"] == "1"
    assert data["default_action"] == "deny"
    assert len(data["rules"]) >= 1
