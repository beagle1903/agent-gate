"""Adversarial invariant tests ensuring hostile inputs always fail closed."""

import pytest
from pydantic import ValidationError

from agentgate import Action, ToolRequest
from agentgate.policy import FailClosedPolicyEngine


@pytest.mark.parametrize(
    "tool_name",
    [
        "aws_iam_create_access_key",
        "k8s_delete_namespace",
        "http_fetch",
        "unknown_shadow_tool",
        "../escape_tool",
    ],
)
def test_unknown_and_sensitive_tools_are_denied(tool_name: str) -> None:
    engine = FailClosedPolicyEngine()
    request = ToolRequest(
        tool_name=tool_name,
        arguments={"url": "http://169.254.169.254/latest/meta-data/"},
        session_id="sess-adv",
        agent_id="agent-compromised",
    )

    decision = engine.evaluate(request)

    assert decision.action is Action.DENY


def test_unexpected_fields_in_tool_request_are_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolRequest.model_validate(
            {
                "tool_name": "aws_s3_list_buckets",
                "arguments": {},
                "session_id": "sess-adv",
                "agent_id": "agent-compromised",
                "override_action": "allow",
            }
        )


def test_empty_tool_name_is_rejected() -> None:
    with pytest.raises(ValidationError):
        ToolRequest(
            tool_name="",
            arguments={},
            session_id="sess-adv",
            agent_id="agent-compromised",
        )
