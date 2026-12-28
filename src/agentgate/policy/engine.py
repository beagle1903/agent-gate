"""Deterministic, stateless runtime policy evaluation engine."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentgate.policy.loader import load_policy, parse_policy_yaml
from agentgate.policy.schema import PolicyDocument, PolicyRule
from agentgate.policy.validators import (
    IPNetwork,
    compile_arg_regex,
    compile_tool_glob,
    is_blocked_by_cidrs,
    matches_regex_condition,
    normalize_path_prefix,
    parse_cidr_network,
    path_within_prefixes,
    validate_arguments_safety,
    validate_tool_name,
)
from agentgate.types import Action, Decision, ToolRequest


@dataclass(frozen=True, slots=True)
class _CompiledRule:
    """Pre-compiled immutable representation of a `PolicyRule` for fast evaluation."""

    rule: PolicyRule
    tool_patterns: tuple[re.Pattern[str], ...]
    arg_matches: tuple[tuple[str, str, re.Pattern[str]], ...]
    arg_blocks_cidr: tuple[tuple[str, tuple[IPNetwork, ...]], ...]
    arg_path_prefixes: tuple[tuple[str, tuple[str, ...]], ...]
    allowed_args: frozenset[str] | None
    required_args: frozenset[str] | None


def _compile_rule(rule: PolicyRule) -> _CompiledRule:
    cond = rule.conditions
    return _CompiledRule(
        rule=rule,
        tool_patterns=tuple(compile_tool_glob(p) for p in rule.tools),
        arg_matches=tuple(
            (arg, pat, compile_arg_regex(pat)) for arg, pat in cond.arg_matches.items()
        ),
        arg_blocks_cidr=tuple(
            (arg, tuple(parse_cidr_network(c) for c in cidrs))
            for arg, cidrs in cond.arg_blocks_cidr.items()
        ),
        arg_path_prefixes=tuple(
            (arg, tuple(normalize_path_prefix(p) for p in prefixes))
            for arg, prefixes in cond.arg_path_prefixes.items()
        ),
        allowed_args=frozenset(cond.allowed_args) if cond.allowed_args is not None else None,
        required_args=frozenset(cond.required_args) if cond.required_args is not None else None,
    )


def _default_rule_reason(rule: PolicyRule, tool_name: str) -> str:
    if rule.reason is not None:
        return rule.reason
    return f"Tool '{tool_name}' matched rule '{rule.id}' ({rule.action.value})."


class PolicyEngine:
    """Pure, stateless, deterministic policy evaluation engine.

    Evaluation precedence:
    1. Strict zero-trust validation of `ToolRequest` (tool identifier, nesting depth,
       JSON value types, null bytes, and path traversal checks). Any violation denies.
    2. Explicit `deny` rules in declaration order (explicit deny always overrides allow).
    3. First matching non-deny rule (`require_approval`, `dry_run`, `allow`) in order.
    4. Document `default_action` (`Action.DENY`) when no rule matches.
    """

    def __init__(self, document: PolicyDocument) -> None:
        self._document = document
        compiled = [_compile_rule(rule) for rule in document.rules]
        self._deny_rules: tuple[_CompiledRule, ...] = tuple(
            item for item in compiled if item.rule.action is Action.DENY
        )
        self._non_deny_rules: tuple[_CompiledRule, ...] = tuple(
            item for item in compiled if item.rule.action is not Action.DENY
        )

    @property
    def document(self) -> PolicyDocument:
        """Return the immutable `PolicyDocument` backing this engine."""
        return self._document

    @classmethod
    def from_yaml(cls, content: str) -> PolicyEngine:
        """Parse a YAML string and construct a validated `PolicyEngine`."""
        return cls(parse_policy_yaml(content))

    @classmethod
    def from_file(cls, path: Path | str) -> PolicyEngine:
        """Load a YAML policy file from disk and construct a validated `PolicyEngine`."""
        return cls(load_policy(path))

    def evaluate(self, request: ToolRequest) -> Decision:
        """Deterministically evaluate an untrusted `ToolRequest`."""
        try:
            return self._evaluate_unsafe(request)
        except Exception:
            return Decision(
                action=Action.DENY,
                rule_id=None,
                reason="Policy evaluation failed closed due to an internal error.",
            )

    def _evaluate_unsafe(self, request: ToolRequest) -> Decision:
        if not isinstance(request, ToolRequest):
            return Decision(
                action=Action.DENY,
                rule_id=None,
                reason="Invalid request object (fail-closed).",
            )

        tool_err = validate_tool_name(request.tool_name)
        if tool_err is not None:
            return Decision(action=Action.DENY, rule_id=None, reason=tool_err)

        arg_err = validate_arguments_safety(request.arguments)
        if arg_err is not None:
            return Decision(action=Action.DENY, rule_id=None, reason=arg_err)

        for compiled_rule in self._deny_rules:
            if self._rule_matches(compiled_rule, request.tool_name, request.arguments):
                return Decision(
                    action=Action.DENY,
                    rule_id=compiled_rule.rule.id,
                    reason=_default_rule_reason(compiled_rule.rule, request.tool_name),
                )

        for compiled_rule in self._non_deny_rules:
            if self._rule_matches(compiled_rule, request.tool_name, request.arguments):
                return Decision(
                    action=compiled_rule.rule.action,
                    rule_id=compiled_rule.rule.id,
                    reason=_default_rule_reason(compiled_rule.rule, request.tool_name),
                )

        return Decision(
            action=self._document.default_action,
            rule_id=None,
            reason=f"Tool '{request.tool_name}' denied by default (no matching rule).",
        )

    @staticmethod
    def _rule_matches(
        compiled: _CompiledRule,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> bool:
        if not any(pattern.match(tool_name) for pattern in compiled.tool_patterns):
            return False

        if compiled.required_args is not None and not compiled.required_args.issubset(arguments):
            return False

        if compiled.allowed_args is not None and not set(arguments).issubset(compiled.allowed_args):
            return False

        permissive = compiled.rule.action in (Action.ALLOW, Action.DRY_RUN)
        for arg_name, raw_pattern, regex in compiled.arg_matches:
            if arg_name not in arguments:
                return False
            if not matches_regex_condition(
                arguments[arg_name],
                regex,
                raw_pattern=raw_pattern,
                permissive=permissive,
            ):
                return False

        for arg_name, prefixes in compiled.arg_path_prefixes:
            if arg_name not in arguments:
                return False
            if not path_within_prefixes(arguments[arg_name], prefixes):
                return False

        if compiled.arg_blocks_cidr:
            present_checks = [
                is_blocked_by_cidrs(arguments[arg_name], networks)
                for arg_name, networks in compiled.arg_blocks_cidr
                if arg_name in arguments
            ]
            # Fail closed if all target CIDR arguments were omitted, or if any present
            # target argument is malformed or resolves within a blocked CIDR.
            if not present_checks or any(present_checks):
                return True
            return False

        return True
