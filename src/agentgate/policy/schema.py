"""Strict Pydantic v2 schema models for AgentGate YAML policies."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agentgate.policy.validators import (
    compile_arg_regex,
    compile_tool_glob,
    normalize_path_prefix,
    parse_cidr_network,
)
from agentgate.types import Action


class RuleConditions(BaseModel):
    """Deterministic argument conditions attached to a policy rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    arg_matches: dict[str, str] = Field(default_factory=dict)
    arg_blocks_cidr: dict[str, list[str]] = Field(default_factory=dict)
    arg_path_prefixes: dict[str, list[str]] = Field(default_factory=dict)
    allowed_args: list[str] | None = None
    required_args: list[str] | None = None

    @field_validator("arg_matches")
    @classmethod
    def _validate_arg_matches(cls, value: dict[str, str]) -> dict[str, str]:
        for arg_name, pattern in value.items():
            if not arg_name or arg_name.strip() != arg_name:
                raise ValueError("Argument names in 'arg_matches' must be non-empty.")
            compile_arg_regex(pattern)
        return value

    @field_validator("arg_blocks_cidr")
    @classmethod
    def _validate_arg_blocks_cidr(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for arg_name, cidrs in value.items():
            if not arg_name or arg_name.strip() != arg_name:
                raise ValueError("Argument names in 'arg_blocks_cidr' must be non-empty.")
            if not cidrs:
                msg = f"CIDR list for argument '{arg_name}' in 'arg_blocks_cidr' must not be empty."
                raise ValueError(msg)
            for cidr in cidrs:
                parse_cidr_network(cidr)
        return value

    @field_validator("arg_path_prefixes")
    @classmethod
    def _validate_arg_path_prefixes(cls, value: dict[str, list[str]]) -> dict[str, list[str]]:
        for arg_name, prefixes in value.items():
            if not arg_name or arg_name.strip() != arg_name:
                raise ValueError("Argument names in 'arg_path_prefixes' must be non-empty.")
            if not prefixes:
                msg = (
                    f"Path prefix list for argument '{arg_name}' in 'arg_path_prefixes' "
                    "must not be empty."
                )
                raise ValueError(msg)
            for prefix in prefixes:
                normalize_path_prefix(prefix)
        return value

    @field_validator("allowed_args", "required_args")
    @classmethod
    def _validate_arg_name_lists(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        seen: set[str] = set()
        for arg_name in value:
            if not arg_name or arg_name.strip() != arg_name:
                raise ValueError("Argument names in 'allowed_args'/'required_args' must be valid.")
            if arg_name in seen:
                msg = f"Duplicate argument name '{arg_name}' in condition list."
                raise ValueError(msg)
            seen.add(arg_name)
        return value

    @model_validator(mode="after")
    def _validate_consistent_arg_lists(self) -> RuleConditions:
        if self.allowed_args is not None and self.required_args is not None:
            disallowed_required = set(self.required_args) - set(self.allowed_args)
            if disallowed_required:
                missing = ", ".join(sorted(disallowed_required))
                msg = f"'required_args' contains keys not present in 'allowed_args': {missing}."
                raise ValueError(msg)
        return self

    def is_empty(self) -> bool:
        """Return True when no condition predicates are configured."""
        return (
            not self.arg_matches
            and not self.arg_blocks_cidr
            and not self.arg_path_prefixes
            and self.allowed_args is None
            and self.required_args is None
        )


class PolicyRule(BaseModel):
    """Single deterministic authorization rule in a policy document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1)
    tools: list[str] = Field(min_length=1)
    conditions: RuleConditions = Field(default_factory=RuleConditions)
    action: Action
    reason: str | None = None

    @field_validator("id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        if value.strip() != value:
            raise ValueError("Rule 'id' must not have leading or trailing whitespace.")
        return value

    @field_validator("tools")
    @classmethod
    def _validate_tools(cls, value: list[str]) -> list[str]:
        for pattern in value:
            compile_tool_glob(pattern)
        return value

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str | None) -> str | None:
        if value is not None and not value.strip():
            raise ValueError("Rule 'reason' must not be empty or whitespace-only when specified.")
        return value

    @model_validator(mode="after")
    def _validate_rule_semantics(self) -> PolicyRule:
        if "conditions" in self.model_fields_set and self.conditions.is_empty():
            msg = f"Rule '{self.id}' specifies an explicit 'conditions' block with no conditions."
            raise ValueError(msg)
        if self.conditions.arg_blocks_cidr and self.action is not Action.DENY:
            msg = (
                f"Rule '{self.id}' uses 'arg_blocks_cidr' with action '{self.action.value}'; "
                "'arg_blocks_cidr' is only valid on rules with action 'deny'."
            )
            raise ValueError(msg)
        return self


class PolicyDocument(BaseModel):
    """Top-level validated policy document."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal["1"] = "1"
    default_action: Action = Action.DENY
    rules: list[PolicyRule] = Field(default_factory=list)

    @field_validator("default_action")
    @classmethod
    def _enforce_fail_closed_default(cls, value: Action) -> Action:
        if value is not Action.DENY:
            msg = (
                f"Invalid default_action '{value.value}': AgentGate enforces fail-closed "
                "semantics and requires default_action to be 'deny'."
            )
            raise ValueError(msg)
        return value

    @field_validator("rules")
    @classmethod
    def _enforce_unique_rule_ids(cls, value: list[PolicyRule]) -> list[PolicyRule]:
        seen_ids: set[str] = set()
        for rule in value:
            if rule.id in seen_ids:
                msg = f"Duplicate rule id '{rule.id}' in policy document."
                raise ValueError(msg)
            seen_ids.add(rule.id)
        return value
