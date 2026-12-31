"""Strict Pydantic v2 credential mapping configuration and safe YAML loader.

Security invariants enforced by this module:

* **No hardcoded secrets:** Credential bindings reference environment variable
  or secret-provider keys (``env_var``), never literal secret fields; unknown
  fields are rejected with ``extra="forbid"``.
* **Fail-closed defaults:** ``default_behavior`` defaults to ``"deny"`` so
  unmatched tools cannot silently proceed without explicit scope configuration.
* **Header & glob safety:** Tool globs reuse the strict ASCII glob compiler,
  header names enforce RFC 7230 token syntax and block hop-by-hop smuggling
  headers, and header prefixes reject control characters and credential patterns.
* **Sanitized errors:** YAML parse errors and Pydantic validation errors never
  echo raw input values or YAML line snippets.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Final, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, field_validator
from yaml.nodes import MappingNode

from agentgate.broker.exceptions import BrokerConfigError
from agentgate.policy.validators import compile_tool_glob
from agentgate.sanitizer import DefaultOutputSanitizer
from agentgate.sanitizer.patterns import DEFAULT_SECRET_PATTERNS, redact_high_entropy_tokens

_SCOPE_ID_RE: Final = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_ENV_VAR_NAME_RE: Final = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
_HTTP_HEADER_NAME_RE: Final = re.compile(r"\A[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}\Z")
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x1f\x7f]")
_MAX_PREFIX_CHARS: Final = 64
_MAX_DESCRIPTION_CHARS: Final = 512
_CONFIG_ERROR_SANITIZER: Final = DefaultOutputSanitizer(max_error_bytes=512)

# Schema-owned field names permitted to appear in validation error paths/messages.
_KNOWN_SCHEMA_KEYS: Final[frozenset[str]] = frozenset(
    {
        "default_behavior",
        "description",
        "env_var",
        "headers",
        "id",
        "name",
        "prefix",
        "required",
        "scopes",
        "tools",
        "version",
    }
)

# Hop-by-hop or framing headers that must never be injected by a credential broker.
_FORBIDDEN_HEADER_NAMES: Final[frozenset[str]] = frozenset(
    {
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)


class HeaderBinding(BaseModel):
    """Maps a single upstream HTTP header to an environment/provider secret key."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    env_var: str
    prefix: str = ""
    required: bool = True

    @field_validator("name")
    @classmethod
    def _validate_header_name(cls, value: str) -> str:
        if not _HTTP_HEADER_NAME_RE.match(value):
            raise ValueError(
                "header name must be a valid ASCII HTTP token without whitespace or control chars"
            )
        if value.lower() in _FORBIDDEN_HEADER_NAMES:
            raise ValueError(f"header name '{value.lower()}' is forbidden for credential injection")
        return value

    @field_validator("env_var")
    @classmethod
    def _validate_env_var(cls, value: str) -> str:
        if not _ENV_VAR_NAME_RE.match(value):
            raise ValueError(
                "env_var must be a valid identifier (ASCII letters, digits, underscores; "
                "must not start with a digit)"
            )
        return value

    @field_validator("prefix")
    @classmethod
    def _validate_prefix(cls, value: str) -> str:
        if len(value) > _MAX_PREFIX_CHARS:
            raise ValueError(f"prefix must be at most {_MAX_PREFIX_CHARS} characters")
        if _CONTROL_CHAR_RE.search(value) or not value.isascii():
            raise ValueError("prefix must contain only printable ASCII characters")
        if value:
            for pattern in DEFAULT_SECRET_PATTERNS:
                if pattern.pattern.search(value):
                    raise ValueError(
                        "prefix appears to contain a literal secret; use env_var instead"
                    )
            if redact_high_entropy_tokens(value) != value:
                raise ValueError(
                    "prefix appears to contain a high-entropy secret; use env_var instead"
                )
        return value


class CredentialScope(BaseModel):
    """Associates tool-name glob patterns with scoped upstream header bindings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    tools: tuple[str, ...] = Field(min_length=1)
    headers: tuple[HeaderBinding, ...] = Field(default_factory=tuple)
    description: str | None = None

    _compiled_tools: tuple[re.Pattern[str], ...] = PrivateAttr(default=())

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        if not _SCOPE_ID_RE.match(value):
            raise ValueError(
                "scope id must start with an alphanumeric character and contain only "
                "ASCII letters, digits, '_', '.', or '-'"
            )
        return value

    @field_validator("tools")
    @classmethod
    def _validate_tools(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if not value:
            raise ValueError("tools must contain at least one tool glob pattern")
        for pattern in value:
            try:
                compile_tool_glob(pattern)
            except ValueError:
                raise ValueError(
                    "invalid tool glob pattern: only ASCII letters, digits, "
                    "'_', '.', ':', '-', '*', and '?' are permitted (no '..' or slashes)"
                ) from None
        return value

    @field_validator("headers")
    @classmethod
    def _validate_unique_headers(
        cls, value: tuple[HeaderBinding, ...]
    ) -> tuple[HeaderBinding, ...]:
        seen: set[str] = set()
        for idx, binding in enumerate(value):
            lowered = binding.name.lower()
            if lowered in seen:
                raise ValueError(f"duplicate header binding at index {idx} in credential scope")
            seen.add(lowered)
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) > _MAX_DESCRIPTION_CHARS:
            raise ValueError(f"description must be at most {_MAX_DESCRIPTION_CHARS} characters")
        if _CONTROL_CHAR_RE.search(value):
            raise ValueError("description must not contain control characters")
        return value

    def model_post_init(self, __context: Any) -> None:
        compiled = tuple(compile_tool_glob(pattern) for pattern in self.tools)
        object.__setattr__(self, "_compiled_tools", compiled)

    def matches_tool(self, tool_name: str) -> bool:
        """Return ``True`` if ``tool_name`` matches any compiled glob in this scope."""
        return any(regex.match(tool_name) is not None for regex in self._compiled_tools)


class CredentialConfig(BaseModel):
    """Top-level credential mapping configuration for ``EnvCredentialBroker``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal["1"] = "1"
    default_behavior: Literal["deny", "empty"] = "deny"
    scopes: tuple[CredentialScope, ...] = Field(default_factory=tuple)

    @field_validator("scopes")
    @classmethod
    def _validate_unique_scope_ids(
        cls, value: tuple[CredentialScope, ...]
    ) -> tuple[CredentialScope, ...]:
        seen: set[str] = set()
        for idx, scope in enumerate(value):
            if scope.id in seen:
                raise ValueError(f"duplicate credential scope id at index {idx}")
            seen.add(scope.id)
        return value


def _check_no_duplicate_yaml_keys(node: yaml.Node) -> None:
    """Recursively reject duplicate YAML mapping keys without echoing unknown keys."""
    if isinstance(node, MappingNode):
        seen_keys: set[tuple[str, str]] = set()
        for key_node, value_node in node.value:
            key_text = str(key_node.value)
            key_signature = (key_node.tag, key_text)
            if key_signature in seen_keys:
                safe_key = key_text if key_text in _KNOWN_SCHEMA_KEYS else "<unknown_key>"
                raise BrokerConfigError(
                    f"Duplicate YAML key '{safe_key}' detected in broker configuration."
                )
            seen_keys.add(key_signature)
            _check_no_duplicate_yaml_keys(value_node)
    elif isinstance(node, yaml.SequenceNode):
        for item_node in node.value:
            _check_no_duplicate_yaml_keys(item_node)


def _format_yaml_error(exc: yaml.YAMLError) -> str:
    """Format a YAML error without echoing raw line snippets or secrets."""
    raw_problem = getattr(exc, "problem", None) or type(exc).__name__
    problem = _CONFIG_ERROR_SANITIZER.sanitize_error(str(raw_problem), include_type=False)
    mark = getattr(exc, "problem_mark", None)
    if mark is not None:
        return (
            f"Failed to parse broker config YAML at line {mark.line + 1}, "
            f"column {mark.column + 1}: {problem}"
        )
    return f"Failed to parse broker config YAML: {problem}"


def _format_error_location(loc: tuple[int | str, ...]) -> str:
    """Render a Pydantic error location using only schema-owned field names and indices."""
    if not loc:
        return "<config>"
    safe_parts: list[str] = []
    for part in loc:
        if isinstance(part, int):
            safe_parts.append(str(part))
        elif isinstance(part, str) and part in _KNOWN_SCHEMA_KEYS:
            safe_parts.append(part)
        else:
            safe_parts.append("<unknown_field>")
    return ".".join(safe_parts)


def _format_validation_error(exc: ValidationError) -> str:
    """Format Pydantic validation errors strictly without echoing raw input values or keys."""
    parts: list[str] = []
    for err in exc.errors(include_url=False, include_input=False):
        location = _format_error_location(err["loc"])
        safe_msg = _CONFIG_ERROR_SANITIZER.sanitize_error(str(err["msg"]), include_type=False)
        parts.append(f"{location}: {safe_msg}")
    return "; ".join(parts)


def parse_broker_config_yaml(content: str) -> CredentialConfig:
    """Parse and strictly validate a YAML broker configuration string."""
    if not isinstance(content, str) or not content.strip():
        raise BrokerConfigError("Broker YAML content must be a non-empty string.")

    try:
        stream_nodes: list[yaml.Node] = list(yaml.compose_all(content, Loader=yaml.SafeLoader))
    except yaml.YAMLError as exc:
        raise BrokerConfigError(_format_yaml_error(exc)) from None

    if len(stream_nodes) != 1:
        raise BrokerConfigError(
            f"Expected a single YAML broker configuration document, found {len(stream_nodes)}."
        )

    _check_no_duplicate_yaml_keys(stream_nodes[0])

    try:
        raw_data: Any = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise BrokerConfigError(_format_yaml_error(exc)) from None

    if not isinstance(raw_data, dict):
        raise BrokerConfigError("Broker YAML root must be a key-value mapping.")

    try:
        return CredentialConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise BrokerConfigError(
            f"Broker configuration schema validation failed: {_format_validation_error(exc)}"
        ) from None


def load_broker_config(path: Path | str) -> CredentialConfig:
    """Read, parse, and validate a YAML broker configuration file from disk."""
    config_path = Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise BrokerConfigError(f"Unable to read broker config file: {reason}") from None
    except UnicodeDecodeError:
        raise BrokerConfigError("Unable to decode broker config file as UTF-8.") from None

    return parse_broker_config_yaml(raw_text)


__all__ = [
    "CredentialConfig",
    "CredentialScope",
    "HeaderBinding",
    "load_broker_config",
    "parse_broker_config_yaml",
]
