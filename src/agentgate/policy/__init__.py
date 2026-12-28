"""Pure, stateless policy loading and deterministic evaluation."""

from __future__ import annotations

from typing import Protocol

from agentgate.types import Action, Decision, ToolRequest


class PolicyEvaluator(Protocol):
    """Interface for pure, deterministic policy evaluators."""

    def evaluate(self, request: ToolRequest) -> Decision:
        """Evaluate an untrusted tool request and return a deterministic decision."""
        ...


class FailClosedPolicyEngine:
    """Default fail-closed policy engine scaffold that denies every request."""

    def evaluate(self, request: ToolRequest) -> Decision:
        """Unconditionally deny until explicit rules are loaded and matched."""
        return Decision(
            action=Action.DENY,
            rule_id=None,
            reason=f"Tool '{request.tool_name}' denied by default (fail-closed).",
        )


__all__ = ["FailClosedPolicyEngine", "PolicyEvaluator"]
