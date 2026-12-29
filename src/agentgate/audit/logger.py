"""Append-only, fsync'd, single-writer JSONL audit logger."""

from __future__ import annotations

import asyncio
import os
import sys
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Final, Self

from agentgate.audit.exceptions import (
    AuditChainError,
    AuditLockError,
    AuditSerializationError,
    AuditWriteError,
)
from agentgate.audit.records import (
    GENESIS_HASH,
    AuditRecord,
    build_audit_record,
    canonical_record_line,
    compute_record_hash,
)
from agentgate.audit.redaction import MAX_PREVIEW_CHARS, MIN_PREVIEW_CHARS, Redactor
from agentgate.audit.verify import (
    MAX_RECORD_BYTES,
    _LineError,
    _parse_record_line,
    verify_audit_log,
)
from agentgate.types import Decision, ToolRequest

_O_BINARY: Final = getattr(os, "O_BINARY", 0)
_TAIL_CHUNK: Final = 4096

if sys.platform == "win32":  # pragma: no cover - platform specific
    import msvcrt

    def _lock_file(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)

    def _unlock_file(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)

    def _fsync_dir(directory: Path) -> None:
        # Windows does not support os.open/os.fsync on directory handles.
        del directory

else:  # pragma: no cover - platform specific
    import fcntl

    def _lock_file(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock_file(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)

    def _fsync_dir(directory: Path) -> None:
        dir_fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _ensure_parent_dirs(parent: Path) -> None:
    """Create missing parent directories and fsync each newly created entry."""
    resolved = parent if parent.is_absolute() else (Path.cwd() / parent)
    missing: list[Path] = []
    cursor = resolved
    while not cursor.exists():
        missing.append(cursor)
        if cursor.parent == cursor:  # pragma: no cover - filesystem root always exists
            break
        cursor = cursor.parent
    resolved.mkdir(parents=True, exist_ok=True)
    if missing:
        for directory in [*missing, cursor]:
            _fsync_dir(directory)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _os_reason(exc: OSError) -> str:
    return exc.strerror or type(exc).__name__


def _acquire_writer_lock(lock_path: Path) -> int:
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_BINARY, 0o600)
    except OSError as exc:
        raise AuditLockError(f"cannot open audit lock file {lock_path}: {_os_reason(exc)}") from exc
    try:
        _lock_file(fd)
    except OSError as exc:
        os.close(fd)
        raise AuditLockError(f"audit log lock {lock_path} is held by another writer") from exc
    return fd


def _release_writer_lock(fd: int) -> None:
    try:
        _unlock_file(fd)
    finally:
        os.close(fd)


def _read_tail_head(path: Path) -> str:
    """Return the ``record_hash`` of the last record without a full scan."""
    with path.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)
        if size == 0:
            return GENESIS_HASH
        handle.seek(size - 1)
        if handle.read(1) != b"\n":
            raise AuditChainError(f"audit log {path} ends with an incomplete record")
        pos = size - 1
        data = b""
        while pos > 0 and b"\n" not in data:
            if len(data) > MAX_RECORD_BYTES:
                raise AuditChainError(f"last record in audit log {path} exceeds maximum size")
            step = min(_TAIL_CHUNK, pos)
            pos -= step
            handle.seek(pos)
            data = handle.read(step) + data
    last_line = data.rsplit(b"\n", 1)[-1]
    try:
        record = _parse_record_line(last_line)
    except _LineError as err:
        raise AuditChainError(
            f"last record in audit log {path} is invalid: {err.message}"
        ) from None
    if compute_record_hash(record) != record.record_hash:
        raise AuditChainError(f"last record in audit log {path} has an invalid record_hash")
    return record.record_hash


class JsonlAuditLogger:
    """Tamper-evident audit logger writing one hash-chained JSON record per line.

    Guarantees:

    * **Append-only:** the file is opened with ``O_APPEND`` and never rewritten.
    * **Durable:** each record is written with a single buffered-free write and
      ``os.fsync`` before :meth:`record`/:meth:`append` returns.
    * **Chained:** every record's ``prev_hash`` is the previous ``record_hash``;
      reopening an existing log resumes from its last record.
    * **Concurrency-safe:** a thread lock serializes appends in-process and an
      exclusive OS lock on ``<path>.lock`` prevents a second writer process.
    * **Fail-closed:** any write failure raises :class:`AuditWriteError` and
      permanently disables the logger; an invalid existing log refuses to open.
    """

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        clock: Callable[[], datetime] | None = None,
        redactor: Redactor | None = None,
        preview_max_chars: int = MAX_PREVIEW_CHARS,
        verify_on_open: bool = True,
    ) -> None:
        if not MIN_PREVIEW_CHARS <= preview_max_chars <= MAX_RECORD_BYTES:
            raise ValueError(
                f"preview_max_chars must be between {MIN_PREVIEW_CHARS} and {MAX_RECORD_BYTES}"
            )
        self._path = Path(path)
        self._clock = clock or _utc_now
        self._redactor = redactor
        self._preview_max_chars = preview_max_chars
        self._lock = threading.Lock()
        self._failed = False
        self._fd: int | None = None
        try:
            _ensure_parent_dirs(self._path.parent)
        except OSError as exc:
            raise AuditWriteError(
                f"cannot create audit log directory {self._path.parent}: {_os_reason(exc)}"
            ) from exc
        self._lock_fd: int | None = _acquire_writer_lock(
            self._path.with_name(self._path.name + ".lock")
        )
        try:
            created_new_file = not self._path.exists()
            self._head = self._load_head(verify_on_open)
            self._fd = os.open(
                self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _O_BINARY, 0o600
            )
            if created_new_file:
                _fsync_dir(self._path.parent)
        except OSError as exc:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                os.close(fd)
            self._release_lock()
            raise AuditWriteError(f"cannot open audit log {self._path}: {_os_reason(exc)}") from exc
        except BaseException:
            self._release_lock()
            raise

    @property
    def path(self) -> Path:
        return self._path

    @property
    def head_hash(self) -> str:
        """``record_hash`` of the most recently persisted record (or genesis)."""
        return self._head

    @property
    def closed(self) -> bool:
        return self._fd is None

    def _load_head(self, verify_on_open: bool) -> str:
        if not self._path.exists():
            return GENESIS_HASH
        if not verify_on_open:
            return _read_tail_head(self._path)
        report = verify_audit_log(self._path)
        if not report.ok:
            raise AuditChainError(
                f"refusing to append to audit log {self._path} that failed verification: "
                f"{report.issues[0]}"
            )
        return report.head_hash

    def _release_lock(self) -> None:
        if self._lock_fd is not None:
            fd, self._lock_fd = self._lock_fd, None
            _release_writer_lock(fd)

    def _require_writable(self) -> int:
        if self._failed:
            raise AuditWriteError("audit logger is in a failed state; refusing further writes")
        if self._fd is None:
            raise AuditWriteError("audit logger is closed")
        return self._fd

    def _persist(self, fd: int, record: AuditRecord) -> None:
        line = canonical_record_line(record)
        if len(line) - 1 > MAX_RECORD_BYTES:
            raise AuditSerializationError(
                f"serialized audit record exceeds maximum size ({MAX_RECORD_BYTES} bytes)"
            )
        try:
            start_size = os.fstat(fd).st_size
        except OSError as exc:
            self._failed = True
            raise AuditWriteError(f"cannot stat audit log {self._path}: {_os_reason(exc)}") from exc
        try:
            view = memoryview(line)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write to audit log")
                view = view[written:]
            os.fsync(fd)
        except OSError as exc:
            self._failed = True
            self._rollback(fd, start_size)
            raise AuditWriteError(
                f"failed to persist audit record to {self._path}: {_os_reason(exc)}"
            ) from exc
        self._head = record.record_hash

    def _rollback(self, fd: int, size: int) -> None:
        """Best-effort removal of a partially written line after a failure."""
        try:
            os.ftruncate(fd, size)
            os.fsync(fd)
        except OSError:
            # The logger is already disabled; a later open will fail verification.
            return

    def record(
        self, request: ToolRequest, decision: Decision, *, approver: str | None = None
    ) -> AuditRecord:
        """Build, chain, and durably append a record for a tool decision.

        Raises:
            AuditSerializationError: If the request cannot be safely encoded.
            AuditWriteError: If the record cannot be persisted.
        """
        with self._lock:
            fd = self._require_writable()
            record = build_audit_record(
                request,
                decision,
                prev_hash=self._head,
                timestamp=self._clock(),
                approver=approver,
                redactor=self._redactor,
                preview_max_chars=self._preview_max_chars,
            )
            self._persist(fd, record)
            return record

    async def arecord(
        self, request: ToolRequest, decision: Decision, *, approver: str | None = None
    ) -> AuditRecord:
        """Async wrapper around :meth:`record` that keeps fsync off the event loop."""
        return await asyncio.to_thread(self.record, request, decision, approver=approver)

    def append(self, record: AuditRecord) -> None:
        """Append a pre-built record after strictly validating its chain linkage.

        Prefer :meth:`record`, which builds and redacts the record atomically.

        Raises:
            AuditChainError: If ``prev_hash`` is not the current head or
                ``record_hash`` does not match the record contents.
            AuditWriteError: If the record cannot be persisted.
        """
        with self._lock:
            fd = self._require_writable()
            if record.prev_hash != self._head:
                raise AuditChainError("record prev_hash does not match the current chain head")
            if compute_record_hash(record) != record.record_hash:
                raise AuditChainError("record_hash does not match the record contents")
            self._persist(fd, record)

    def close(self) -> None:
        """Close the log file and release the writer lock (idempotent)."""
        with self._lock:
            if self._fd is not None:
                fd, self._fd = self._fd, None
                try:
                    os.close(fd)
                finally:
                    self._release_lock()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()
