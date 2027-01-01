"""MCP and Streamable HTTP transport proxy layer.

This package handles framing and transport only; it must not contain policy logic.
"""

from __future__ import annotations

from agentgate.proxy.models import (
    ProxyError,
    ProxyServerConfig,
    ToolCallHandler,
    TransportMode,
    UpstreamConnectionError,
    UpstreamHttpTarget,
    UpstreamStdioTarget,
)
from agentgate.proxy.server import MCPProxyServer
from agentgate.proxy.upstream import MCPUpstreamClient

__all__ = [
    "MCPProxyServer",
    "MCPUpstreamClient",
    "ProxyError",
    "ProxyServerConfig",
    "ToolCallHandler",
    "TransportMode",
    "UpstreamConnectionError",
    "UpstreamHttpTarget",
    "UpstreamStdioTarget",
]
