"""Transport configuration models and protocols for the MCP proxy layer.

This module defines framing and transport types only and contains no policy,
approval, credential-brokering, or audit logic.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit
from uuid import uuid4

import mcp.types as mcp_types
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ProxyError(Exception):
    """Base exception for MCP proxy transport errors."""


class UpstreamConnectionError(ProxyError):
    """Raised when connecting to or communicating with an upstream MCP server fails."""


class TransportMode(StrEnum):
    """Supported downstream MCP server transport modes."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable-http"


def _reject_null_bytes(value: str, field_name: str) -> str:
    if "\x00" in value:
        raise ValueError(f"{field_name} must not contain null bytes")
    return value


class UpstreamStdioTarget(BaseModel):
    """Configuration for spawning an upstream MCP server over ``stdio``."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    command: str = Field(min_length=1)
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = None
    cwd: str | None = None

    @field_validator("command")
    @classmethod
    def _validate_command(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("command must not be blank")
        return _reject_null_bytes(value, "command")

    @field_validator("args")
    @classmethod
    def _validate_args(cls, value: list[str]) -> list[str]:
        return [_reject_null_bytes(arg, "args") for arg in value]

    @field_validator("cwd")
    @classmethod
    def _validate_cwd(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _reject_null_bytes(value, "cwd")


class UpstreamHttpTarget(BaseModel):
    """Configuration for connecting to an upstream MCP server over Streamable HTTP."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    url: str = Field(min_length=1)
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=3_600.0, allow_inf_nan=False)
    sse_read_timeout_seconds: float = Field(default=300.0, gt=0.0, le=3_600.0, allow_inf_nan=False)

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or value != value.strip():
            raise ValueError("url must not contain whitespace or control characters")
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("url must use http or https scheme")
        if not parsed.hostname:
            raise ValueError("url must include a valid host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("url must not embed credentials in userinfo")
        return value


class ProxyServerConfig(BaseModel):
    """Configuration for the downstream MCP proxy server."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    server_name: str = Field(default="agentgate", min_length=1)
    server_version: str = Field(default="0.1.0")
    default_session_id: str = Field(
        default_factory=lambda: f"sess-{uuid4().hex[:12]}",
        min_length=1,
    )
    default_agent_id: str = Field(default="mcp-client", min_length=1)
    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8080, ge=0, le=65_535)
    streamable_http_path: str = Field(default="/mcp", min_length=1)
    json_response: bool = True
    stateless_http: bool = False
    max_request_body_size: int = Field(default=1_048_576, ge=1_024, le=16_777_216)

    @field_validator("streamable_http_path")
    @classmethod
    def _validate_http_path(cls, value: str) -> str:
        if not value.startswith("/"):
            raise ValueError("streamable_http_path must start with '/'")
        return value


@runtime_checkable
class ToolCallHandler(Protocol):
    """Transport-agnostic handler invoked by the MCP proxy server."""

    async def handle_tool_call(
        self,
        *,
        tool_name: Any,
        arguments: Any,
        session_id: str,
        agent_id: str,
    ) -> mcp_types.CallToolResult:
        """Process a single untrusted MCP ``tools/call`` invocation."""
        ...

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        """Return the tool catalog exposed to MCP clients (preserving pagination)."""
        ...


__all__ = [
    "ProxyError",
    "ProxyServerConfig",
    "ToolCallHandler",
    "TransportMode",
    "UpstreamConnectionError",
    "UpstreamHttpTarget",
    "UpstreamStdioTarget",
]
