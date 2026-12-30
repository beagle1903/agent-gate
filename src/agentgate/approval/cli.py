"""Asynchronous interactive CLI human-in-the-loop approval provider.

Security invariants enforced by this module:

* **Fail-closed always:** Timeout, EOF, closed streams, malformed or empty
  responses, non-``require_approval`` decisions, cancellation, and internal
  errors always result in denial (``DENIED`` or ``TIMEOUT``), never implicit
  approval.
* **Stream safety:** Interactive prompts are written exclusively to ``stderr``,
  a controlling TTY, or an explicitly injected non-``stdout`` stream so MCP
  ``stdio`` JSON-RPC framing on ``stdout`` is never corrupted.
* **Terminal & credential hygiene:** Tool metadata and arguments are scrubbed
  with :class:`~agentgate.sanitizer.DefaultOutputSanitizer`, ANSI/control/bidi
  escape sequences are stripped, and JSON arguments are rendered ASCII-safe so
  neither raw secrets nor terminal-spoofing payloads reach the operator.
* **Serialized prompts:** Concurrent approval requests on the same provider are
  serialized with an event-loop lock so prompts never interleave.
"""

from __future__ import annotations

import asyncio
import contextlib
import getpass
import inspect
import io
import json
import math
import os
import re
import select
import sys
import threading
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol, runtime_checkable

from agentgate.approval.models import (
    ApprovalOutcome,
    ApprovalResult,
    CLIApprovalConfig,
)
from agentgate.sanitizer import DEFAULT_SECRET_PATTERNS, DefaultOutputSanitizer
from agentgate.types import Action, Decision, ToolRequest

_OPERATOR_ENV_VAR: Final = "AGENTGATE_OPERATOR"
_FALLBACK_OPERATOR_ID: Final = "unknown-operator"
_PROMPT_TRUNCATION_SUFFIX: Final = "...[truncated]"
_PROMPT_DIVIDER: Final = "=" * 60
_PROMPT_SUBDIVIDER: Final = "-" * 60
_MAX_FIELD_SCAN_CHARS: Final = 4_096
_MAX_DRAIN_BYTES: Final = 65_536

# Strip CSI, OSC, and 2-byte ESC terminal sequences, C0/C1 control chars, and
# Unicode bidirectional formatting characters (Trojan Source / prompt spoofing).
_ANSI_SEQUENCE_RE: Final = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CONTROL_AND_BIDI_RE: Final = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)
_WHITESPACE_RUN_RE: Final = re.compile(r"[\r\n\t]+")
_TRAILING_TOKEN_RE: Final = re.compile(r"[A-Za-z0-9+/=_.-]+\Z")
_PARTIAL_REDACTION_TAG_RE: Final = re.compile(r"\[REDACTED(?::[a-z0-9_]*)?\Z")


@runtime_checkable
class SyncLineReader(Protocol):
    """Minimal synchronous line-reader protocol (e.g., ``TextIO``, ``StringIO``)."""

    def readline(self) -> str | bytes: ...


@runtime_checkable
class AsyncLineReader(Protocol):
    """Minimal asynchronous line-reader protocol (e.g., ``asyncio.StreamReader``)."""

    def readline(self) -> Awaitable[str | bytes]: ...


@runtime_checkable
class TextWriter(Protocol):
    """Minimal writable text stream protocol for operator prompts."""

    def write(self, data: str, /) -> int: ...

    def flush(self) -> None: ...


ApprovalInputStream = SyncLineReader | AsyncLineReader | asyncio.StreamReader
ApprovalOutputStream = TextWriter


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _strip_terminal_unsafe(text: str) -> str:
    """Remove ANSI escapes, control chars, newlines, and bidi overrides."""
    cleaned = _ANSI_SEQUENCE_RE.sub("", text)
    cleaned = _WHITESPACE_RUN_RE.sub(" ", cleaned)
    cleaned = _CONTROL_AND_BIDI_RE.sub("", cleaned)
    return cleaned


def _redact_explicit_secrets(text: str) -> str:
    """Mask explicit credential patterns without masking random correlation IDs."""
    redacted = text
    for pattern in DEFAULT_SECRET_PATTERNS:
        redacted = pattern.redact(redacted)
    return redacted


def _sanitize_display_field(value: str, *, max_chars: int, full_redaction: bool = False) -> str:
    """Sanitize a single-line metadata field for operator terminal output."""
    presliced = False
    if full_redaction:
        sanitizer = DefaultOutputSanitizer(max_output_bytes=max(128, max_chars * 4))
        text = sanitizer.sanitize(value)
    else:
        window = value
        if len(window) > _MAX_FIELD_SCAN_CHARS:
            presliced = True
            window = _TRAILING_TOKEN_RE.sub("", window[:_MAX_FIELD_SCAN_CHARS])
        text = _redact_explicit_secrets(window)
    text = _strip_terminal_unsafe(text).strip()
    if presliced or len(text) > max_chars:
        budget = max(1, max_chars - len(_PROMPT_TRUNCATION_SUFFIX))
        prefix = _PARTIAL_REDACTION_TAG_RE.sub("", text[:budget])
        text = prefix + _PROMPT_TRUNCATION_SUFFIX
    return text


def _sanitize_operator_id(raw: str) -> str:
    """Normalize and scrub an operator identifier for audit attribution."""
    cleaned = _sanitize_display_field(raw, max_chars=128, full_redaction=False)
    return cleaned


def resolve_operator_id(explicit: str | None = None) -> str:
    """Resolve the operator identifier for approval audit metadata.

    Precedence:
      1. Explicitly configured ``explicit`` value (validated non-empty).
      2. ``AGENTGATE_OPERATOR`` environment variable (if non-empty).
      3. Current OS user via :func:`getpass.getuser`.
      4. ``USER`` / ``USERNAME`` environment variables.
      5. ``"unknown-operator"`` fallback.

    Raises:
        ValueError: If ``explicit`` is provided but empty after sanitization.
    """
    if explicit is not None:
        cleaned = _sanitize_operator_id(explicit)
        if not cleaned:
            raise ValueError("operator_id must be a non-empty string")
        return cleaned

    env_operator = os.environ.get(_OPERATOR_ENV_VAR)
    if env_operator:
        cleaned = _sanitize_operator_id(env_operator)
        if cleaned:
            return cleaned

    try:
        os_user = getpass.getuser()
    except Exception:
        os_user = ""
    if os_user:
        cleaned = _sanitize_operator_id(os_user)
        if cleaned:
            return cleaned

    for env_key in ("USER", "USERNAME"):
        candidate = os.environ.get(env_key)
        if candidate:
            cleaned = _sanitize_operator_id(candidate)
            if cleaned:
                return cleaned

    return _FALLBACK_OPERATOR_ID


def _safe_fileno(stream: object) -> int | None:
    """Return an integer file descriptor for ``stream`` if available, else ``None``."""
    fileno_fn = getattr(stream, "fileno", None)
    if not callable(fileno_fn):
        return None
    try:
        fd = fileno_fn()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return None
    return fd if isinstance(fd, int) and not isinstance(fd, bool) else None


def _is_stdout_stream(stream: object) -> bool:
    """Return ``True`` if ``stream`` refers to process ``stdout``."""
    if stream is sys.stdout or stream is sys.__stdout__:
        return True
    stream_fd = _safe_fileno(stream)
    if stream_fd is None:
        return False
    stdout_fds = {
        fd
        for candidate in (sys.stdout, sys.__stdout__)
        if candidate is not None and (fd := _safe_fileno(candidate)) is not None
    }
    stdout_fds.add(1)
    return stream_fd in stdout_fds


def _format_redacted_arguments(
    arguments: dict[str, Any],
    *,
    sanitizer: DefaultOutputSanitizer,
) -> str:
    """Redact and render tool arguments as bounded, terminal-safe ASCII JSON."""
    sanitized = sanitizer.sanitize_json(arguments)
    serialized = json.dumps(sanitized, sort_keys=True, ensure_ascii=True)
    return _strip_terminal_unsafe(serialized)


def format_approval_prompt(
    request: ToolRequest,
    decision: Decision,
    *,
    timeout_seconds: float,
    config: CLIApprovalConfig | None = None,
    sanitizer: DefaultOutputSanitizer | None = None,
) -> str:
    """Build a clear, redacted, terminal-safe approval summary for the operator."""
    cfg = config if config is not None else CLIApprovalConfig()
    active_sanitizer = (
        sanitizer
        if sanitizer is not None
        else DefaultOutputSanitizer(max_output_bytes=cfg.max_args_display_bytes)
    )

    tool_name = _sanitize_display_field(request.tool_name, max_chars=cfg.max_field_chars)
    session_id = _sanitize_display_field(request.session_id, max_chars=cfg.max_field_chars)
    agent_id = _sanitize_display_field(request.agent_id, max_chars=cfg.max_field_chars)
    rule_id = (
        "<none>"
        if decision.rule_id is None
        else _sanitize_display_field(decision.rule_id, max_chars=cfg.max_field_chars)
    )
    reason = _sanitize_display_field(
        decision.reason,
        max_chars=cfg.max_reason_chars,
        full_redaction=True,
    )
    args_display = _format_redacted_arguments(request.arguments, sanitizer=active_sanitizer)

    timeout_str = f"{timeout_seconds:g}s"
    lines = [
        "",
        _PROMPT_DIVIDER,
        "[AgentGate] Human Approval Required",
        _PROMPT_SUBDIVIDER,
        f"  Tool:            {tool_name}",
        f"  Session ID:      {session_id}",
        f"  Agent ID:        {agent_id}",
        f"  Matched Rule ID: {rule_id}",
        f"  Reason:          {reason}",
        f"  Arguments:       {args_display}",
        f"  Timeout:         {timeout_str}",
        _PROMPT_SUBDIVIDER,
        "Approve this tool call? [y/N]: ",
    ]
    return "\n".join(lines)


def parse_approval_response(
    raw: str | bytes,
    *,
    max_response_bytes: int = 256,
) -> tuple[ApprovalOutcome, str]:
    """Parse an operator response line deterministically and fail-closed.

    Only explicit ASCII ``y`` or ``yes`` (case-insensitive, surrounding ASCII
    whitespace ignored) returns ``ApprovalOutcome.APPROVED``. All other inputs
    — including EOF, empty lines, explicit ``n``/``no``, Unicode lookalikes,
    control characters, oversized inputs, or malformed text — return
    ``ApprovalOutcome.DENIED``.

    Returns:
        A ``(outcome, reason)`` pair.
    """
    if isinstance(raw, bytes):
        if len(raw) == 0:
            return ApprovalOutcome.DENIED, "Approval denied (EOF on input stream)."
        if len(raw) > max_response_bytes:
            return ApprovalOutcome.DENIED, "Approval denied (response exceeded maximum length)."
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ApprovalOutcome.DENIED, "Approval denied (invalid UTF-8 response)."
    elif isinstance(raw, str):
        if len(raw) == 0:
            return ApprovalOutcome.DENIED, "Approval denied (EOF on input stream)."
        if len(raw.encode("utf-8", errors="replace")) > max_response_bytes:
            return ApprovalOutcome.DENIED, "Approval denied (response exceeded maximum length)."
        text = raw
    else:
        return ApprovalOutcome.DENIED, "Approval denied (malformed response type)."

    stripped = text.strip(" \t\r\n")
    if not stripped:
        return ApprovalOutcome.DENIED, "Approval denied by default (empty response)."

    if not stripped.isascii():
        return ApprovalOutcome.DENIED, "Approval denied (non-ASCII/malformed response)."

    normalized = stripped.lower()
    if normalized in ("y", "yes"):
        return ApprovalOutcome.APPROVED, "Approved by operator."
    if normalized in ("n", "no"):
        return ApprovalOutcome.DENIED, "Denied by operator."
    return ApprovalOutcome.DENIED, "Approval denied (unrecognized response)."


@dataclass(frozen=True, slots=True)
class _SyncReadResult:
    """Result of a bounded synchronous line read."""

    data: Any
    tainted: bool = False


def _open_tty_streams() -> tuple[io.IOBase, io.TextIOBase]:  # pragma: no cover - OS TTY device
    """Open the controlling terminal for input and output without touching stdout.

    On POSIX, input is opened unbuffered (``rb``, ``buffering=0``) so reads are
    interruptible via ``select`` and never hold a ``BufferedReader`` lock across
    timeout or cancellation.
    """
    if sys.platform == "win32":
        in_handle: io.IOBase = open("CONIN$", encoding="utf-8", errors="strict")
        try:
            out_handle = open("CONOUT$", "w", encoding="utf-8", errors="replace")
        except BaseException:
            in_handle.close()
            raise
        return in_handle, out_handle

    in_handle = open("/dev/tty", "rb", buffering=0)
    try:
        out_handle = open("/dev/tty", "w", encoding="utf-8", errors="replace")
    except BaseException:
        in_handle.close()
        raise
    return in_handle, out_handle


def _has_newline(chunk: str | bytes) -> bool:
    if isinstance(chunk, bytes):
        return b"\n" in chunk
    return "\n" in chunk


def _is_interruptible_posix_raw_stream(stream: object) -> int | None:
    """Return the raw fd if ``stream`` is a POSIX unbuffered stream safe for ``select``."""
    if sys.platform == "win32" or not isinstance(stream, io.RawIOBase):
        return None
    fd = _safe_fileno(stream)
    return fd if fd is not None and fd >= 0 else None


def _read_posix_fd_interruptible(  # pragma: no cover - POSIX select path
    fd: int,
    max_bytes: int,
    stop_event: threading.Event,
    wake_r: int,
) -> _SyncReadResult:
    """Read one bounded line from a POSIX raw fd, waking immediately on cancel/timeout."""
    limit = max_bytes + 1
    buf = bytearray()
    total_read = 0
    saw_line_end = False

    while True:
        if stop_event.is_set():
            return _SyncReadResult(b"", tainted=False)
        readable, _, _ = select.select([fd, wake_r], [], [])
        if stop_event.is_set() or wake_r in readable:
            return _SyncReadResult(b"", tainted=False)
        if fd not in readable:
            continue
        byte = os.read(fd, 1)
        if not byte:
            saw_line_end = True
            break
        total_read += 1
        if len(buf) < limit:
            buf.extend(byte)
        if byte == b"\n":
            saw_line_end = True
            break
        if len(buf) >= limit and total_read >= _MAX_DRAIN_BYTES:
            break

    tainted = len(buf) >= limit and not saw_line_end
    return _SyncReadResult(bytes(buf), tainted=tainted)


def _read_sync_bounded_line(readline_fn: Callable[..., Any], max_bytes: int) -> _SyncReadResult:
    """Read one line with a size cap and drain any remainder to prevent line smuggling.

    Marks the result ``tainted=True`` if draining reaches ``_MAX_DRAIN_BYTES``
    without encountering a newline or EOF so the caller can retire the stream.
    """
    limit = max_bytes + 1
    try:
        chunk = readline_fn(limit)
    except TypeError:
        return _SyncReadResult(readline_fn(), tainted=False)

    if (
        not isinstance(chunk, str | bytes)
        or len(chunk) == 0
        or len(chunk) < limit
        or _has_newline(chunk)
    ):
        return _SyncReadResult(chunk, tainted=False)

    # If the caller's line exceeded ``max_bytes``, drain the remainder of the
    # same line (up to a hard cap) so a trailing "yes\\n" cannot spill into a
    # subsequent approval prompt on the same stream.
    drained = len(chunk)
    while drained < _MAX_DRAIN_BYTES:
        extra = readline_fn(1024)
        if not isinstance(extra, str | bytes) or len(extra) == 0:
            return _SyncReadResult(chunk, tainted=False)
        drained += len(extra)
        if _has_newline(extra):
            return _SyncReadResult(chunk, tainted=False)

    return _SyncReadResult(chunk, tainted=True)


async def _read_line_async(
    stream: ApprovalInputStream,
    *,
    max_bytes: int,
    owned_in_handle: io.IOBase | None = None,
    on_pending: Callable[[threading.Event], None] | None = None,
    on_tainted: Callable[[], None] | None = None,
) -> str | bytes:
    """Read a single bounded line from either an async or sync input stream.

    Synchronous blocking readers run on a daemon thread so a timed-out read
    never blocks event-loop shutdown. When ``owned_in_handle`` is provided,
    closing it is owned by the reader lifecycle so the event loop never blocks
    waiting on a buffered reader's internal lock.
    """
    readline_fn = getattr(stream, "readline", None)
    if not callable(readline_fn):
        if owned_in_handle is not None:
            with contextlib.suppress(Exception):
                owned_in_handle.close()
        raise TypeError("input stream does not provide a callable readline() method")

    if isinstance(stream, asyncio.StreamReader):
        try:
            return await stream.readline()
        except ValueError:
            if on_tainted is not None:
                on_tainted()
            raise

    if inspect.iscoroutinefunction(readline_fn):
        try:
            result = await readline_fn()
            if not isinstance(result, str | bytes):
                raise TypeError("async readline() must return str or bytes")
            return result
        finally:
            if owned_in_handle is not None:
                with contextlib.suppress(Exception):
                    owned_in_handle.close()

    # Some custom async readers define a regular function returning an awaitable.
    # For synchronous readers, run in a daemon thread so timeouts never stall exit.
    loop = asyncio.get_running_loop()
    future: asyncio.Future[Any] = loop.create_future()
    done_event = threading.Event()
    stop_event = threading.Event()

    raw_fd = _is_interruptible_posix_raw_stream(stream)
    wake_r: int | None = None
    wake_w: int | None = None
    wake_lock: threading.Lock | None = None
    wake_closed = False
    if raw_fd is not None:  # pragma: no cover - POSIX select path
        wake_r, wake_w = os.pipe()
        wake_lock = threading.Lock()

    if on_pending is not None:
        on_pending(done_event)

    def _signal_stop() -> None:
        stop_event.set()
        if wake_lock is not None and wake_w is not None:  # pragma: no cover - POSIX select path
            with wake_lock:
                if not wake_closed:
                    with contextlib.suppress(OSError):
                        os.write(wake_w, b"\x00")

    def _worker() -> None:
        nonlocal wake_closed
        sync_result: _SyncReadResult | None = None
        error: BaseException | None = None
        try:
            if raw_fd is not None and wake_r is not None:  # pragma: no cover - POSIX select path
                sync_result = _read_posix_fd_interruptible(raw_fd, max_bytes, stop_event, wake_r)
            else:
                sync_result = _read_sync_bounded_line(readline_fn, max_bytes)
            if sync_result.tainted and on_tainted is not None:
                on_tainted()
        except BaseException as exc:
            error = exc
        finally:
            if wake_lock is not None:  # pragma: no cover - POSIX select path
                with wake_lock:
                    wake_closed = True
                    for fd_to_close in (wake_r, wake_w):
                        if fd_to_close is not None:
                            with contextlib.suppress(OSError):
                                os.close(fd_to_close)
            if owned_in_handle is not None:
                with contextlib.suppress(Exception):
                    owned_in_handle.close()
            done_event.set()

        if error is not None:
            if not future.done():
                loop.call_soon_threadsafe(_set_future_exception, future, error)
            return
        if sync_result is not None and not future.done():
            loop.call_soon_threadsafe(_set_future_result, future, sync_result.data)

    thread = threading.Thread(
        target=_worker,
        name="agentgate-approval-reader",
        daemon=True,
    )
    try:
        thread.start()
    except BaseException:
        if wake_lock is not None:  # pragma: no cover - POSIX select path
            with wake_lock:
                wake_closed = True
                for fd_to_close in (wake_r, wake_w):
                    if fd_to_close is not None:
                        with contextlib.suppress(OSError):
                            os.close(fd_to_close)
        if owned_in_handle is not None:
            with contextlib.suppress(Exception):
                owned_in_handle.close()
        done_event.set()
        raise
    try:
        raw = await future
    except BaseException:
        _signal_stop()
        raise

    if inspect.isawaitable(raw):
        awaited = await raw
        if not isinstance(awaited, str | bytes):
            raise TypeError("readline() awaitable must return str or bytes")
        return awaited
    if not isinstance(raw, str | bytes):
        raise TypeError("readline() must return str or bytes")
    return raw


def _set_future_result(future: asyncio.Future[Any], value: Any) -> None:
    if not future.done():
        future.set_result(value)


def _set_future_exception(future: asyncio.Future[Any], exc: BaseException) -> None:
    if not future.done():
        future.set_exception(exc)


class CLIApprovalProvider:
    """Async interactive CLI human-in-the-loop approval provider.

    Conforms to :class:`~agentgate.approval.ApprovalProvider`.
    """

    def __init__(
        self,
        *,
        input_stream: ApprovalInputStream | None = None,
        output_stream: ApprovalOutputStream | None = None,
        operator_id: str | None = None,
        config: CLIApprovalConfig | None = None,
        sanitizer: DefaultOutputSanitizer | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if output_stream is not None and _is_stdout_stream(output_stream):
            raise ValueError(
                "output_stream must not be stdout (MCP stdio streams must never be corrupted)"
            )
        self._config = config if config is not None else CLIApprovalConfig()
        self._input_stream = input_stream
        self._output_stream = output_stream
        self._operator_id = resolve_operator_id(operator_id)
        self._sanitizer = (
            sanitizer
            if sanitizer is not None
            else DefaultOutputSanitizer(max_output_bytes=self._config.max_args_display_bytes)
        )
        self._clock = clock or _utc_now
        self._last_result: ApprovalResult | None = None
        self._locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )
        self._stream_state_lock = threading.Lock()
        self._retired_streams: list[Any] = []
        self._pending_streams: list[tuple[Any, threading.Event]] = []

    @property
    def config(self) -> CLIApprovalConfig:
        """Return the immutable provider configuration."""
        return self._config

    @property
    def operator_id(self) -> str:
        """Return the resolved operator identity recorded on approvals."""
        return self._operator_id

    @property
    def last_result(self) -> ApprovalResult | None:
        """Return the most recent :class:`ApprovalResult`, if any."""
        return self._last_result

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[loop] = lock
        return lock

    def _record_result(
        self,
        outcome: ApprovalOutcome,
        *,
        approver: str | None,
        reason: str,
    ) -> ApprovalResult:
        result = ApprovalResult(
            outcome=outcome,
            approver=approver,
            responded_at=self._clock(),
            reason=reason,
        )
        self._last_result = result
        return result

    def _retire_stream(self, stream: Any) -> None:
        with self._stream_state_lock:
            if not any(existing is stream for existing in self._retired_streams):
                self._retired_streams.append(stream)

    def _is_stream_retired(self, stream: Any) -> bool:
        with self._stream_state_lock:
            return any(existing is stream for existing in self._retired_streams)

    def _register_pending_stream(self, stream: Any, done_event: threading.Event) -> None:
        with self._stream_state_lock:
            self._pending_streams = [
                (existing, ev) for existing, ev in self._pending_streams if not ev.is_set()
            ]
            self._pending_streams.append((stream, done_event))

    def _has_pending_read(self, stream: Any) -> bool:
        with self._stream_state_lock:
            self._pending_streams = [
                (existing, ev) for existing, ev in self._pending_streams if not ev.is_set()
            ]
            return any(existing is stream for existing, _ in self._pending_streams)

    def _resolve_streams(
        self,
    ) -> tuple[
        ApprovalInputStream,
        ApprovalOutputStream,
        io.IOBase | None,
        io.TextIOBase | None,
    ]:
        """Resolve operator input/output streams without ever returning stdout."""
        owned_in: io.IOBase | None = None
        owned_out: io.TextIOBase | None = None
        in_stream = self._input_stream
        out_stream = self._output_stream

        if self._config.use_tty and (in_stream is None or out_stream is None):
            tty_in, tty_out = _open_tty_streams()
            if in_stream is None:
                in_stream = tty_in
                owned_in = tty_in
            else:
                tty_in.close()
            if out_stream is None:
                out_stream = tty_out
                owned_out = tty_out
            else:
                tty_out.close()
        else:
            if in_stream is None:
                in_stream = sys.stdin
            if out_stream is None:
                out_stream = sys.stderr

        if out_stream is None or _is_stdout_stream(out_stream):
            if owned_in is not None:
                owned_in.close()
            if owned_out is not None:
                owned_out.close()
            raise RuntimeError("refusing to write approval prompt to stdout")
        if in_stream is None:
            if owned_in is not None:
                owned_in.close()
            if owned_out is not None:
                owned_out.close()
            raise RuntimeError("approval input stream is unavailable")

        return in_stream, out_stream, owned_in, owned_out

    @staticmethod
    def _safe_write(stream: ApprovalOutputStream, text: str) -> None:
        stream.write(text)
        stream.flush()

    @staticmethod
    def _best_effort_notice(stream: ApprovalOutputStream | None, message: str) -> None:
        if stream is None:
            return
        try:
            if not _is_stdout_stream(stream):
                stream.write(message)
                stream.flush()
        except Exception:
            return

    async def request_approval_result(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        timeout_seconds: float | None = None,
    ) -> ApprovalResult:
        """Prompt an operator asynchronously and return a structured ``ApprovalResult``.

        Always fails closed: invalid timeouts, non-``require_approval`` decisions,
        EOF, closed streams, malformed inputs, timeouts, and internal exceptions
        never return ``ApprovalOutcome.APPROVED``.
        """
        effective_timeout = (
            self._config.default_timeout_seconds if timeout_seconds is None else timeout_seconds
        )

        if not isinstance(request, ToolRequest) or not isinstance(decision, Decision):
            return self._record_result(
                ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval denied (invalid request or decision object).",
            )

        if decision.action is not Action.REQUIRE_APPROVAL:
            return self._record_result(
                ApprovalOutcome.DENIED,
                approver=None,
                reason=(
                    f"Approval denied (decision action '{decision.action.value}'"
                    " is not approvable)."
                ),
            )

        if (
            isinstance(effective_timeout, bool)
            or not isinstance(effective_timeout, int | float)
            or not math.isfinite(effective_timeout)
        ):
            return self._record_result(
                ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval denied (invalid timeout value).",
            )

        if effective_timeout <= 0.0:
            return self._record_result(
                ApprovalOutcome.TIMEOUT,
                approver=None,
                reason="Approval timed out (non-positive timeout).",
            )

        out_stream: ApprovalOutputStream | None = None
        owned_in: io.IOBase | None = None
        owned_out: io.TextIOBase | None = None
        in_handed_off = False
        try:
            async with asyncio.timeout(float(effective_timeout)):
                async with self._get_lock():
                    prompt = format_approval_prompt(
                        request,
                        decision,
                        timeout_seconds=float(effective_timeout),
                        config=self._config,
                        sanitizer=self._sanitizer,
                    )
                    in_stream, out_stream, owned_in, owned_out = self._resolve_streams()
                    if self._is_stream_retired(in_stream):
                        return self._record_result(
                            ApprovalOutcome.DENIED,
                            approver=None,
                            reason="Approval denied (input stream retired after malformed input).",
                        )
                    if self._has_pending_read(in_stream):
                        return self._record_result(
                            ApprovalOutcome.DENIED,
                            approver=None,
                            reason=(
                                "Approval denied (input stream has a pending read"
                                " from an earlier request)."
                            ),
                        )
                    self._safe_write(out_stream, prompt)
                    in_handed_off = True
                    raw_response = await _read_line_async(
                        in_stream,
                        max_bytes=self._config.max_response_bytes,
                        owned_in_handle=owned_in,
                        on_pending=lambda ev: self._register_pending_stream(in_stream, ev),
                        on_tainted=lambda: self._retire_stream(in_stream),
                    )
        except TimeoutError:
            self._best_effort_notice(
                out_stream,
                "\n[AgentGate] Approval timed out; request denied.\n",
            )
            return self._record_result(
                ApprovalOutcome.TIMEOUT,
                approver=None,
                reason="Approval request timed out.",
            )
        except asyncio.CancelledError:
            self._best_effort_notice(
                out_stream,
                "\n[AgentGate] Approval cancelled; request denied.\n",
            )
            result = self._record_result(
                ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval request cancelled.",
            )
            current_task = asyncio.current_task()
            if current_task is not None and current_task.cancelling() > 0:
                raise
            return result
        except Exception:
            self._best_effort_notice(
                out_stream,
                "\n[AgentGate] Approval prompt error; request denied.\n",
            )
            return self._record_result(
                ApprovalOutcome.DENIED,
                approver=None,
                reason="Approval denied (prompt I/O or internal error).",
            )
        finally:
            if not in_handed_off and owned_in is not None:
                with contextlib.suppress(Exception):
                    owned_in.close()
            if owned_out is not None:
                with contextlib.suppress(Exception):
                    owned_out.close()

        is_eof = len(raw_response) == 0
        outcome, reason = parse_approval_response(
            raw_response,
            max_response_bytes=self._config.max_response_bytes,
        )
        approver = None if is_eof else self._operator_id
        return self._record_result(outcome, approver=approver, reason=reason)

    async def request_approval(
        self,
        request: ToolRequest,
        decision: Decision,
        *,
        timeout_seconds: float | None = None,
    ) -> ApprovalOutcome:
        """Request explicit approval; timeouts and errors must fail closed."""
        result = await self.request_approval_result(
            request,
            decision,
            timeout_seconds=timeout_seconds,
        )
        return result.outcome


__all__ = [
    "ApprovalInputStream",
    "ApprovalOutputStream",
    "AsyncLineReader",
    "CLIApprovalProvider",
    "SyncLineReader",
    "TextWriter",
    "format_approval_prompt",
    "parse_approval_response",
    "resolve_operator_id",
]
