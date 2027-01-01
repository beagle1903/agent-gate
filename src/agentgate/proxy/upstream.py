"""Upstream MCP client transport adapter (``stdio`` and Streamable HTTP).

This module handles transport framing and connection lifecycle for talking to
an upstream MCP server. It contains no policy, approval, or auditing logic.
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Mapping
from contextvars import ContextVar
from types import TracebackType
from typing import Self, TextIO

import httpx2
import mcp.types as mcp_types
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client

from agentgate.proxy.models import (
    UpstreamConnectionError,
    UpstreamHttpTarget,
    UpstreamStdioTarget,
)
from agentgate.types import ToolRequest

# Task-local header bag propagated across MCP's ContextSendStream strictly for
# the duration of an authorized Streamable HTTP `tools/call` POST request.
_UPSTREAM_REQUEST_HEADERS: ContextVar[Mapping[str, str] | None] = ContextVar(
    "agentgate_upstream_request_headers",
    default=None,
)


async def _inject_scoped_request_headers(request: httpx2.Request) -> None:
    """Attach per-call scoped headers only to outbound POST tool-call requests."""
    if request.method.upper() != "POST":
        return
    scoped = _UPSTREAM_REQUEST_HEADERS.get()
    if not scoped:
        return
    for name, value in scoped.items():
        request.headers[name] = value


class MCPUpstreamClient:
    """Transparent upstream MCP client over ``stdio``, Streamable HTTP, or an existing session."""

    def __init__(
        self,
        *,
        stdio_target: UpstreamStdioTarget | None = None,
        http_target: UpstreamHttpTarget | None = None,
        session: ClientSession | None = None,
        http_transport: httpx2.AsyncBaseTransport | None = None,
        errlog: TextIO | None = None,
        supports_headers: bool | None = None,
    ) -> None:
        configured = sum(x is not None for x in (stdio_target, http_target, session))
        if configured != 1:
            raise ValueError("Specify exactly one of 'stdio_target', 'http_target', or 'session'.")
        self._stdio_target = stdio_target
        self._http_target = http_target
        self._external_session = session
        self._http_transport = http_transport
        self._errlog = errlog if errlog is not None else sys.stderr
        if supports_headers is not None:
            self._supports_headers = supports_headers
        else:
            self._supports_headers = http_target is not None

        self._exit_stack: contextlib.AsyncExitStack | None = None
        self._session: ClientSession | None = session

    @classmethod
    def from_stdio(
        cls,
        target: UpstreamStdioTarget,
        *,
        errlog: TextIO | None = None,
    ) -> Self:
        """Create an upstream client that spawns a local MCP server over ``stdio``."""
        return cls(stdio_target=target, errlog=errlog, supports_headers=False)

    @classmethod
    def from_streamable_http(
        cls,
        target: UpstreamHttpTarget,
        *,
        http_transport: httpx2.AsyncBaseTransport | None = None,
    ) -> Self:
        """Create an upstream client for a remote Streamable HTTP MCP server."""
        return cls(
            http_target=target,
            http_transport=http_transport,
            supports_headers=True,
        )

    @classmethod
    def from_session(
        cls,
        session: ClientSession,
        *,
        supports_headers: bool = False,
    ) -> Self:
        """Wrap an already-initialized :class:`mcp.client.session.ClientSession`."""
        return cls(session=session, supports_headers=supports_headers)

    @property
    def connected(self) -> bool:
        """Return ``True`` when the upstream MCP session is initialized and ready."""
        return self._session is not None

    @property
    def supports_headers(self) -> bool:
        """Return ``True`` when this transport can carry per-request HTTP headers."""
        return self._supports_headers

    async def __aenter__(self) -> Self:
        if self._external_session is not None:
            self._session = self._external_session
            return self

        stack = contextlib.AsyncExitStack()
        try:
            if self._stdio_target is not None:
                params = StdioServerParameters(
                    command=self._stdio_target.command,
                    args=list(self._stdio_target.args),
                    env=self._stdio_target.env,
                    cwd=self._stdio_target.cwd,
                )
                read_stream, write_stream = await stack.enter_async_context(
                    stdio_client(params, errlog=self._errlog)
                )
            elif self._http_target is not None:
                timeout = httpx2.Timeout(
                    self._http_target.timeout_seconds,
                    read=self._http_target.sse_read_timeout_seconds,
                )
                http_client = httpx2.AsyncClient(
                    timeout=timeout,
                    transport=self._http_transport,
                    event_hooks={"request": [_inject_scoped_request_headers]},
                )
                await stack.enter_async_context(http_client)
                read_stream, write_stream = await stack.enter_async_context(
                    streamable_http_client(
                        self._http_target.url,
                        http_client=http_client,
                    )
                )
            else:  # pragma: no cover - guarded by __init__
                raise UpstreamConnectionError("No upstream target configured.")

            session = await stack.enter_async_context(
                ClientSession(read_stream, write_stream, validate_tool_results=False)
            )
            await session.initialize()
            self._exit_stack = stack
            self._session = session
            return self
        except Exception as exc:
            await stack.aclose()
            self._session = None
            self._exit_stack = None
            raise UpstreamConnectionError(
                f"Failed to connect to upstream MCP server: {type(exc).__name__}"
            ) from exc

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._external_session is not None:
            return
        self._session = None
        if self._exit_stack is not None:
            stack, self._exit_stack = self._exit_stack, None
            await stack.aclose()

    def _require_session(self) -> ClientSession:
        if self._session is None:
            raise UpstreamConnectionError("Upstream MCP client is not connected.")
        return self._session

    async def list_tools(
        self,
        *,
        params: mcp_types.PaginatedRequestParams | None = None,
    ) -> mcp_types.ListToolsResult:
        """Query the upstream MCP server's tool catalog without attaching scoped headers."""
        session = self._require_session()
        return await session.list_tools(params=params)

    async def call_tool(
        self,
        request: ToolRequest,
        *,
        headers: Mapping[str, str] = {},
    ) -> mcp_types.CallToolResult:
        """Forward a tool call to the upstream MCP server.

        Scoped ``headers`` are injected per-request on HTTP transports via a
        task-local ``ContextVar`` and never mutated on the shared HTTP client.
        Passing non-empty HTTP headers to a transport that cannot transmit
        headers (such as ``stdio``) fails closed with
        :class:`UpstreamConnectionError`.
        """
        session = self._require_session()
        if headers and not self._supports_headers:
            raise UpstreamConnectionError(
                "Scoped HTTP credential headers cannot be transmitted over this upstream transport."
            )

        token = _UPSTREAM_REQUEST_HEADERS.set(headers if headers else None)
        try:
            return await session.call_tool(
                request.tool_name,
                arguments=request.arguments,
            )
        finally:
            _UPSTREAM_REQUEST_HEADERS.reset(token)


__all__ = ["MCPUpstreamClient"]
