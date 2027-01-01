"""Adversarial invariant tests ensuring hostile inputs and misconfigurations fail closed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from agentgate import Action, ToolRequest
from agentgate.policy import FailClosedPolicyEngine, PolicyEngine, PolicyError, PolicyLoadError


@pytest.mark.parametrize(
    "tool_name",
    [
        "aws_iam_create_access_key",
        "k8s_delete_namespace",
        "http_fetch",
        "unknown_shadow_tool",
        "../escape_tool",
        "mcp__shadow__aws_s3_list_buckets",
        "aws_s3_list_buckets:override",
        "aws_s3_list_buckets.admin",
        "aws_s3_list_bu\u0441kets",  # Cyrillic 'с' homoglyph
        "\ufeffaws_s3_list_buckets",  # Leading BOM
        "aws_s3_list_buckets\u200b",  # Trailing zero-width space
    ],
)
def test_unknown_and_shadowed_tools_are_denied(tool_name: str) -> None:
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


@pytest.mark.parametrize(
    "bad_policy_yaml",
    [
        # Invalid YAML syntax
        "version: '1'\nrules: [unclosed",
        # Forbidden default_action: allow
        'version: "1"\ndefault_action: allow\nrules: []\n',
        # Duplicate YAML keys (smuggling a second action or rule field)
        (
            'version: "1"\ndefault_action: deny\nrules:\n'
            '  - id: r1\n    tools: ["echo"]\n    action: deny\n    action: allow\n'
        ),
        # Unexpected top-level field (strict schema extra="forbid")
        'version: "1"\ndefault_action: deny\nbypass_guardrails: true\nrules: []\n',
        # arg_blocks_cidr illegally placed on an allow rule
        (
            'version: "1"\ndefault_action: deny\nrules:\n'
            '  - id: bad-cidr\n    tools: ["http_fetch"]\n'
            '    conditions:\n      arg_blocks_cidr:\n        url: ["127.0.0.0/8"]\n'
            "    action: allow\n"
        ),
    ],
)
def test_malformed_or_permissive_policies_fail_closed_at_load(bad_policy_yaml: str) -> None:
    with pytest.raises(PolicyError):
        PolicyEngine.from_yaml(bad_policy_yaml)


def test_missing_policy_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError):
        PolicyEngine.from_file(tmp_path / "does-not-exist.yaml")


def test_policy_engine_fails_closed_on_internal_exception_and_bad_request_type() -> None:
    engine = PolicyEngine.from_yaml(
        """
        version: "1"
        default_action: deny
        rules:
          - id: allow-echo
            tools: ["echo"]
            action: allow
        """
    )

    # Non-ToolRequest passed dynamically fails closed.
    bad_decision = engine.evaluate({"tool_name": "echo"})  # type: ignore[arg-type]
    assert bad_decision.action is Action.DENY

    # Simulated internal crash inside evaluation fails closed.
    class _CrashingEngine(PolicyEngine):
        def _evaluate_unsafe(self, request: ToolRequest) -> Any:
            del request
            raise RuntimeError("unexpected internal policy fault")

    crashing = _CrashingEngine(engine.document)
    decision = crashing.evaluate(
        ToolRequest(tool_name="echo", arguments={}, session_id="s", agent_id="a")
    )
    assert decision.action is Action.DENY
    assert decision.rule_id is None


def test_hostile_argument_structures_denied_even_on_allowed_tool() -> None:
    engine = PolicyEngine.from_yaml(
        """
        version: "1"
        default_action: deny
        rules:
          - id: allow-echo
            tools: ["echo"]
            action: allow
        """
    )

    # Nesting deeper than max depth (16).
    deep: Any = "leaf"
    for _ in range(20):
        deep = {"nest": deep}

    hostile_arg_payloads: list[dict[str, Any]] = [
        {"deep": deep},
        {"nan_val": float("nan")},
        {"pos_inf": float("inf")},
        {"neg_inf": float("-inf")},
        {"raw_bytes": b"secret"},
        {"arbitrary_obj": object()},
        {"bad\x00key": "v"},
        {"bad\nkey": "v"},
        {"../traversal_key": "v"},
        {"nested": [{"inner": "../../etc/passwd"}]},
    ]

    for payload in hostile_arg_payloads:
        req = ToolRequest(
            tool_name="echo",
            arguments=payload,
            session_id="sess-adv",
            agent_id="agent-adv",
        )
        decision = engine.evaluate(req)
        assert decision.action is Action.DENY, f"Expected DENY for payload {payload!r}"
