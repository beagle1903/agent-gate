"""Scoped environment/provider credential broker with strict credential isolation.

Security invariants enforced by this module:

* **Credential isolation:** Raw secrets exist only inside the returned
  ``SecretHeaders`` at the upstream execution boundary and never appear in
  ``ToolRequest``, ``Decision``, exception messages, ``repr()``, ``str()``,
  or logs.
* **Authorization enforcement:** Credentials are resolved only for explicitly
  authorized requests (``Action.ALLOW``, or ``Action.REQUIRE_APPROVAL`` paired
  with ``ApprovalOutcome.APPROVED``). ``DENY``, ``DRY_RUN``, and unapproved
  ``REQUIRE_APPROVAL`` decisions always fail closed with
  :class:`~agentgate.broker.exceptions.CredentialAuthorizationError`.
* **Fail-closed resolution:** Missing required secrets, blank values, invalid
  tool names, unmatched tools (under ``default_behavior="deny"``), CRLF/control
  characters in resolved values, and provider lookup errors all raise a
  sanitized :class:`~agentgate.broker.exceptions.CredentialResolutionError`.
"""

from __future__ import annotations

import inspect
import os
import re
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any, Final, Protocol, Self, runtime_checkable

from agentgate.approval import ApprovalOutcome, ApprovalResult
from agentgate.broker.config import (
    CredentialConfig,
    CredentialScope,
    HeaderBinding,
    load_broker_config,
    parse_broker_config_yaml,
)
from agentgate.broker.exceptions import (
    CredentialAuthorizationError,
    CredentialResolutionError,
)
from agentgate.types import Action, Decision, ToolRequest

_REDACTED: Final = "[REDACTED]"
_SAFE_TOOL_NAME_RE: Final = re.compile(r"\A[A-Za-z0-9_.:-]+\Z")
_HEADER_VALUE_CONTROL_RE: Final = re.compile(r"[\x00-\x1f\x7f]")


class SecretHeaders(dict[str, str]):
    """A ``dict[str, str]`` of resolved upstream headers that masks values in ``repr``/``str``.

    Because ``SecretHeaders`` subclasses ``dict[str, str]``, upstream HTTP/MCP
    clients can consume it directly while accidental logging, formatting, or
    traceback rendering never exposes secret values.
    """

    def __repr__(self) -> str:
        masked = ", ".join(f"{key!r}: {_REDACTED!r}" for key in self)
        return f"SecretHeaders({{{masked}}})"

    def __str__(self) -> str:
        return self.__repr__()

    def __format__(self, format_spec: str) -> str:
        return format(str(self), format_spec)

    def copy(self) -> SecretHeaders:
        return SecretHeaders(super().copy())

    def __or__(self, value: Mapping[Any, Any], /) -> Any:
        if not isinstance(value, dict):
            return NotImplemented
        merged = dict(self)
        merged.update(value)
        return SecretHeaders(merged)

    def __ror__(self, value: Mapping[Any, Any], /) -> Any:
        if not isinstance(value, dict):
            return NotImplemented
        merged = dict(value)
        merged.update(self)
        return SecretHeaders(merged)


@runtime_checkable
class SecretProvider(Protocol):
    """Optional pluggable secret backend (e.g., Vault, AWS STS, KMS)."""

    def get_secret(self, name: str) -> str | None | Awaitable[str | None]:
        """Resolve a secret value by key name, or return ``None`` if absent."""
        ...


SecretLookup = SecretProvider | Callable[[str], str | None | Awaitable[str | None]]


def _extract_approval_outcome(
    approval: ApprovalOutcome | ApprovalResult | None,
) -> ApprovalOutcome | None:
    if approval is None:
        return None
    if isinstance(approval, ApprovalOutcome):
        return approval
    if isinstance(approval, ApprovalResult):
        return approval.outcome
    raise CredentialAuthorizationError(
        "Credential resolution denied: invalid approval object provided."
    )


def _verify_authorization(
    decision: Decision | None,
    approval: ApprovalOutcome | ApprovalResult | None,
    *,
    require_decision: bool,
) -> None:
    """Enforce fail-closed authorization before resolving any upstream secret."""
    if decision is None:
        if require_decision:
            raise CredentialAuthorizationError(
                "Credential resolution denied: explicit policy decision is required."
            )
        if approval is not None:
            outcome = _extract_approval_outcome(approval)
            if outcome is not ApprovalOutcome.APPROVED:
                raise CredentialAuthorizationError(
                    "Credential resolution denied: approval was not granted."
                )
        return

    if not isinstance(decision, Decision):
        raise CredentialAuthorizationError(
            "Credential resolution denied: invalid policy decision object."
        )

    if decision.action is Action.ALLOW:
        return

    if decision.action is Action.REQUIRE_APPROVAL:
        outcome = _extract_approval_outcome(approval)
        if outcome is ApprovalOutcome.APPROVED:
            return
        raise CredentialAuthorizationError(
            "Credential resolution denied: require_approval decision has not been approved."
        )

    if decision.action is Action.DRY_RUN:
        raise CredentialAuthorizationError(
            "Credential resolution denied: dry_run calls must not receive upstream credentials."
        )

    raise CredentialAuthorizationError(
        "Credential resolution denied: policy decision does not authorize execution."
    )


def _validate_tool_name(tool_name: object) -> str:
    if (
        not isinstance(tool_name, str)
        or not tool_name
        or not _SAFE_TOOL_NAME_RE.match(tool_name)
        or ".." in tool_name
    ):
        raise CredentialResolutionError(
            "Credential resolution denied: invalid or unsafe tool name."
        )
    return tool_name


def _validate_secret_value(
    raw_value: object,
    *,
    scope_id: str,
    binding: HeaderBinding,
) -> str | None:
    """Validate a resolved secret value without ever including it in error messages."""
    if raw_value is None:
        if binding.required:
            raise CredentialResolutionError(
                f"Required credential '{binding.env_var}' is missing for scope "
                f"'{scope_id}' (header '{binding.name}')."
            )
        return None

    if not isinstance(raw_value, str):
        raise CredentialResolutionError(
            f"Credential '{binding.env_var}' resolved to a non-string value for scope "
            f"'{scope_id}' (header '{binding.name}')."
        )

    if _HEADER_VALUE_CONTROL_RE.search(raw_value):
        raise CredentialResolutionError(
            f"Credential '{binding.env_var}' contains forbidden control characters "
            f"for scope '{scope_id}' (header '{binding.name}')."
        )

    if not raw_value.strip():
        if binding.required:
            raise CredentialResolutionError(
                f"Required credential '{binding.env_var}' is empty for scope "
                f"'{scope_id}' (header '{binding.name}')."
            )
        return None

    return f"{binding.prefix}{raw_value}"


class EnvCredentialBroker:
    """Scoped credential broker resolving upstream headers from env vars or a secret provider.

    Conforms to :class:`~agentgate.broker.CredentialBroker`.
    """

    def __init__(
        self,
        config: CredentialConfig,
        *,
        env: Mapping[str, str] | None = None,
        secret_provider: SecretLookup | None = None,
        require_decision: bool = False,
    ) -> None:
        if not isinstance(config, CredentialConfig):
            raise TypeError("config must be a CredentialConfig instance")
        if env is not None and secret_provider is not None:
            raise ValueError("Specify at most one of 'env' or 'secret_provider', not both.")
        self._config = config
        self._env = env
        self._secret_provider = secret_provider
        self._require_decision = require_decision

    @classmethod
    def from_yaml(
        cls,
        content: str,
        *,
        env: Mapping[str, str] | None = None,
        secret_provider: SecretLookup | None = None,
        require_decision: bool = False,
    ) -> Self:
        """Build an ``EnvCredentialBroker`` from a YAML configuration string."""
        config = parse_broker_config_yaml(content)
        return cls(
            config,
            env=env,
            secret_provider=secret_provider,
            require_decision=require_decision,
        )

    @classmethod
    def from_file(
        cls,
        path: Path | str,
        *,
        env: Mapping[str, str] | None = None,
        secret_provider: SecretLookup | None = None,
        require_decision: bool = False,
    ) -> Self:
        """Build an ``EnvCredentialBroker`` from a YAML configuration file on disk."""
        config = load_broker_config(path)
        return cls(
            config,
            env=env,
            secret_provider=secret_provider,
            require_decision=require_decision,
        )

    @property
    def config(self) -> CredentialConfig:
        """Return the immutable credential mapping configuration."""
        return self._config

    @property
    def require_decision(self) -> bool:
        """Return whether an explicit ``Decision`` is required on every resolution call."""
        return self._require_decision

    def __repr__(self) -> str:
        source = "provider" if self._secret_provider is not None else "env"
        return (
            f"EnvCredentialBroker(scopes={len(self._config.scopes)}, "
            f"default_behavior={self._config.default_behavior!r}, "
            f"source={source!r}, "
            f"require_decision={self._require_decision})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    def match_scope(self, tool_name: str) -> CredentialScope | None:
        """Return the first ``CredentialScope`` matching ``tool_name``, or ``None``."""
        validated_name = _validate_tool_name(tool_name)
        for scope in self._config.scopes:
            if scope.matches_tool(validated_name):
                return scope
        return None

    async def _lookup_secret(
        self,
        *,
        scope_id: str,
        binding: HeaderBinding,
    ) -> object:
        """Resolve a single secret key without leaking underlying backend error text."""
        try:
            if self._secret_provider is not None:
                if isinstance(self._secret_provider, SecretProvider):
                    raw = self._secret_provider.get_secret(binding.env_var)
                else:
                    raw = self._secret_provider(binding.env_var)
                if inspect.isawaitable(raw):
                    return await raw
                return raw

            source = self._env if self._env is not None else os.environ
            return source.get(binding.env_var)
        except Exception:
            raise CredentialResolutionError(
                f"Credential lookup failed for scope '{scope_id}' "
                f"(header '{binding.name}', env_var '{binding.env_var}')."
            ) from None

    async def resolve_headers(
        self,
        request: ToolRequest,
        *,
        decision: Decision | None = None,
        approval: ApprovalOutcome | ApprovalResult | None = None,
    ) -> SecretHeaders:
        """Return scoped authorization headers for an explicitly authorized tool call.

        Raises:
            CredentialAuthorizationError: If authorization is denied, dry-run,
                unapproved, or missing when ``require_decision=True``.
            CredentialResolutionError: If ``request`` is invalid, no scope matches
                under ``default_behavior="deny"``, or a required credential is
                missing, malformed, or fails lookup.
        """
        if not isinstance(request, ToolRequest):
            raise CredentialResolutionError(
                "Credential resolution denied: request must be a ToolRequest."
            )

        _verify_authorization(
            decision,
            approval,
            require_decision=self._require_decision,
        )

        tool_name = _validate_tool_name(request.tool_name)
        scope = self.match_scope(tool_name)
        if scope is None:
            if self._config.default_behavior == "empty":
                return SecretHeaders()
            raise CredentialResolutionError(
                f"No credential scope configured for tool '{tool_name}'."
            )

        resolved = SecretHeaders()
        for binding in scope.headers:
            raw_value = await self._lookup_secret(scope_id=scope.id, binding=binding)
            header_value = _validate_secret_value(
                raw_value,
                scope_id=scope.id,
                binding=binding,
            )
            if header_value is not None:
                resolved[binding.name] = header_value

        return resolved

    async def resolve_authorized_headers(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        approval: ApprovalOutcome | ApprovalResult | None = None,
    ) -> SecretHeaders:
        """Explicitly require a policy ``Decision`` before resolving scoped headers."""
        _verify_authorization(decision, approval, require_decision=True)
        return await self.resolve_headers(request, decision=decision, approval=approval)


__all__ = [
    "EnvCredentialBroker",
    "SecretHeaders",
    "SecretLookup",
    "SecretProvider",
]
