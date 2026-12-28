"""Pure, stateless policy loading and deterministic evaluation."""

from __future__ import annotations

from typing import Protocol

from agentgate.policy.engine import PolicyEngine
from agentgate.policy.exceptions import PolicyError, PolicyLoadError, PolicyValidationError
from agentgate.policy.loader import (
    load_evaluator_fail_closed,
    load_policy,
    parse_evaluator_fail_closed,
    parse_policy_yaml,
)
from agentgate.policy.schema import PolicyDocument, PolicyRule, RuleConditions
from agentgate.types import Action, Decision, ToolRequest


class PolicyEvaluator(Protocol):
    """Interface for pure, deterministic policy evaluators."""

    def evaluate(self, request: ToolRequest) -> Decision:
        """Evaluate an untrusted tool request and return a deterministic decision."""
        ...


class FailClosedPolicyEngine:
    """Default fail-closed policy engine that unconditionally denies every request."""

    def __init__(self, *, reason: str | None = None) -> None:
        self._reason = reason

    def evaluate(self, request: ToolRequest) -> Decision:
        """Unconditionally deny until explicit rules are loaded and matched."""
        reason = (
            self._reason
            if self._reason is not None
            else f"Tool '{request.tool_name}' denied by default (fail-closed)."
        )
        return Decision(
            action=Action.DENY,
            rule_id=None,
            reason=reason,
        )


__all__ = [
    "FailClosedPolicyEngine",
    "PolicyDocument",
    "PolicyEngine",
    "PolicyError",
    "PolicyEvaluator",
    "PolicyLoadError",
    "PolicyRule",
    "PolicyValidationError",
    "RuleConditions",
    "load_evaluator_fail_closed",
    "load_policy",
    "parse_evaluator_fail_closed",
    "parse_policy_yaml",
]
