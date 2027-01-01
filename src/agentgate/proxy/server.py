"""Transparent MCP proxy server transport (``stdio`` and Streamable HTTP).

This module implements MCP protocol framing and transport lifecycle only.
All policy evaluation, approval, credential brokering, sanitization, and
auditing live outside :mod:`agentgate.proxy` in the injected
:class:`~agentgate.proxy.models.ToolCallHandler`.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Final

import anyio
import mcp.types as mcp_types
import uvicorn
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared._stream_protocols import ReadStream, WriteStream
from mcp.shared.exceptions import MCPError
from mcp.shared.message import SessionMessage
from starlette.applications import Starlette

from agentgate.proxy.models import ProxyServerConfig, ToolCallHandler

logger = logging.getLogger(__name__)

_HEADER_SESSION_ID: Final = "x-agentgate-session-id"
_HEADER_MCP_SESSION_ID: Final = "mcp-session-id"
_HEADER_AGENT_ID: Final = "x-agentgate-agent-id"
_CONTROL_CHAR_RE: Final = re.compile(r"[\x00-\x1f\x7f]")
_MAX_IDENTITY_CHARS: Final = 128


def _clean_header_identity(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    if not stripped or _CONTROL_CHAR_RE.search(stripped):
        return None
    return stripped[:_MAX_IDENTITY_CHARS]


def _extract_request_headers(ctx: ServerRequestContext[Any, Any]) -> Any:
    req = ctx.request
    if req is None:
        return None
    return getattr(req, "headers", None)


def _extract_client_info_name(ctx: ServerRequestContext[Any, Any]) -> str | None:
    client_params = getattr(ctx.session, "client_params", None)
    if client_params is None:
        return None
    client_info = getattr(client_params, "client_info", None)
    if client_info is None:
        return None
    return _clean_header_identity(getattr(client_info, "name", None))


def _resolve_session_and_agent(
    ctx: ServerRequestContext[Any, Any],
    config: ProxyServerConfig,
) -> tuple[str, str]:
    headers = _extract_request_headers(ctx)

    session_id: str | None = None
    agent_id: str | None = None

    if headers is not None:
        session_id = _clean_header_identity(headers.get(_HEADER_SESSION_ID))
        if session_id is None:
            session_id = _clean_header_identity(headers.get(_HEADER_MCP_SESSION_ID))
        agent_id = _clean_header_identity(headers.get(_HEADER_AGENT_ID))

    if agent_id is None:
        agent_id = _extract_client_info_name(ctx)

    return (
        session_id if session_id is not None else config.default_session_id,
        agent_id if agent_id is not None else config.default_agent_id,
    )


class MCPProxyServer:
    """MCP server framing layer forwarding tool calls to a :class:`ToolCallHandler`."""

    def __init__(
        self,
        handler: ToolCallHandler,
        *,
        config: ProxyServerConfig | None = None,
    ) -> None:
        self._handler = handler
        self._config = config if config is not None else ProxyServerConfig()
        self._server: Server[Any] = Server(
            self._config.server_name,
            version=self._config.server_version,
            on_list_tools=self._on_list_tools,
            on_call_tool=self._on_call_tool,
        )

    @property
    def config(self) -> ProxyServerConfig:
        """Return the immutable proxy server configuration."""
        return self._config

    @property
    def mcp_server(self) -> Server[Any]:
        """Return the underlying low-level MCP :class:`Server` instance."""
        return self._server

    async def _on_list_tools(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.PaginatedRequestParams | None,
    ) -> mcp_types.ListToolsResult:
        del ctx
        try:
            result = await self._handler.list_tools(params=params)
        except Exception as exc:
            logger.debug("Upstream list_tools failed: %s", type(exc).__name__)
            raise MCPError(
                mcp_types.INTERNAL_ERROR,
                "Failed to list tools from upstream server.",
            ) from None
        if not isinstance(result, mcp_types.ListToolsResult):
            raise MCPError(
                mcp_types.INTERNAL_ERROR,
                "Invalid tool listing response.",
            )
        return result

    async def _on_call_tool(
        self,
        ctx: ServerRequestContext[Any, Any],
        params: mcp_types.CallToolRequestParams,
    ) -> mcp_types.CallToolResult:
        session_id, agent_id = _resolve_session_and_agent(ctx, self._config)
        try:
            result = await self._handler.handle_tool_call(
                tool_name=params.name,
                arguments=params.arguments,
                session_id=session_id,
                agent_id=agent_id,
            )
        except Exception:
            # Fail closed: never allow an uncaught exception to leak internals or crash framing.
            return mcp_types.CallToolResult(
                content=[
                    mcp_types.TextContent(
                        type="text",
                        text="Denied: proxy request handling failed (fail-closed).",
                    )
                ],
                is_error=True,
            )

        if not isinstance(result, mcp_types.CallToolResult):
            return mcp_types.CallToolResult(
                content=[
                    mcp_types.TextContent(
                        type="text",
                        text="Denied: proxy handler returned an invalid result (fail-closed).",
                    )
                ],
                is_error=True,
            )
        return result

    async def serve_streams(
        self,
        read_stream: ReadStream[SessionMessage | Exception],
        write_stream: WriteStream[SessionMessage],
    ) -> None:
        """Serve MCP JSON-RPC traffic over an arbitrary pair of streams."""
        init_options = self._server.create_initialization_options()
        await self._server.run(read_stream, write_stream, init_options)

    async def serve_stdio(
        self,
        *,
        stdin: anyio.AsyncFile[str] | None = None,
        stdout: anyio.AsyncFile[str] | None = None,
    ) -> None:
        """Serve MCP JSON-RPC traffic over ``stdio``."""
        async with stdio_server(stdin=stdin, stdout=stdout) as (read_stream, write_stream):
            await self.serve_streams(read_stream, write_stream)

    def create_streamable_http_app(self) -> Starlette:
        """Build the Starlette ASGI application serving MCP over Streamable HTTP."""
        return self._server.streamable_http_app(
            streamable_http_path=self._config.streamable_http_path,
            json_response=self._config.json_response,
            stateless_http=self._config.stateless_http,
            max_request_body_size=self._config.max_request_body_size,
            host=self._config.host,
        )

    async def serve_streamable_http(self) -> None:
        """Run the Streamable HTTP MCP proxy using ``uvicorn``."""
        app = self.create_streamable_http_app()
        uvicorn_config = uvicorn.Config(
            app=app,
            host=self._config.host,
            port=self._config.port,
            log_level="warning",
            access_log=False,
        )
        server = uvicorn.Server(uvicorn_config)
        await server.serve()


__all__ = ["MCPProxyServer"]
