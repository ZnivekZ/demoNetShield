"""Optional JSONL handoff from the local RouterOS event store to a Wazuh agent.

The DB cursor is committed only after fsync of the file. A restart reconciles
the cursor with the last complete JSONL line, avoiding duplicate appends if a
process stopped between the file write and DB commit. This is a local handoff,
not a Wazuh acknowledgement or an exactly-once guarantee across rotations.
"""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import stat
from pathlib import Path

import structlog
from sqlalchemy import select

from config import get_settings
from database import async_session_factory
from models.mikrotik_log import MikroTikLogEvent, MikroTikLogExportState
from services.mikrotik_log_collector import iso_utc, router_key, utc_now
from services.mikrotik_wazuh import wazuh_json_preview


logger = structlog.get_logger(__name__)
BATCH_SIZE = 200


def _last_complete_sequence(file, router: str) -> int:
    """Repair an interrupted trailing line and read the last durable event."""
    file.seek(0, os.SEEK_END)
    size = file.tell()
    if size == 0:
        return 0
    file.seek(size - 1)
    if file.read(1) != b"\n":
        position = size - 1
        while position >= 0:
            file.seek(position)
            if file.read(1) == b"\n":
                break
            position -= 1
        file.truncate(position + 1)
        size = position + 1
    if size == 0:
        return 0
    position = size - 2
    while position >= 0:
        file.seek(position)
        if file.read(1) == b"\n":
            break
        position -= 1
    file.seek(position + 1)
    line = file.read(size - position - 2)
    payload = json.loads(line)
    sequence = payload.get("sequence")
    if (payload.get("integration") != "netshield_mikrotik" or payload.get("router") != router
            or type(sequence) is not int or sequence < 1):
        raise ValueError("El archivo JSONL no contiene un evento MikroTik válido para este router")
    return sequence


def _append_jsonl(path: Path, router: str, cursor: int, entries: list[tuple[int, dict]]) -> tuple[int, int, int]:
    """Hold an OS file lock while reconciling and appending complete lines."""
    if not path.parent.is_dir():
        raise FileNotFoundError("No existe el directorio de exportación JSONL")
    existed = path.exists()
    flags = os.O_CREAT | os.O_RDWR | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("La ruta JSONL debe ser un archivo regular")
        fcntl.flock(fd, fcntl.LOCK_EX)
        with os.fdopen(fd, "r+b", buffering=0) as file:
            fd = -1
            effective = max(cursor, _last_complete_sequence(file, router))
            before = effective
            pending = [(sequence, payload) for sequence, payload in entries if sequence > before]
            if pending:
                blob = b"".join((json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                                for _, payload in pending)
                file.seek(0, os.SEEK_END)
                remaining = memoryview(blob)
                while remaining:
                    written = file.write(remaining)
                    if not written:
                        raise OSError("No se pudo completar la escritura JSONL")
                    remaining = remaining[written:]
                os.fsync(file.fileno())
                effective = pending[-1][0]
            elif not existed:
                os.fsync(file.fileno())
        if not existed:
            directory = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        return before, effective, len(pending)
    finally:
        if fd != -1:
            os.close(fd)


class MikroTikWazuhExporter:
    def __init__(self, *, settings=None, session_factory=None):
        self.settings = settings or get_settings()
        self.session_factory = session_factory or async_session_factory
        self.router_key = router_key(self.settings)
        self.path = Path(self.settings.mikrotik_log_wazuh_export_path)
        self._lock = asyncio.Lock()

    async def poll_once(self) -> dict:
        """Append retained events in sequence order, then commit the cursor."""
        async with self._lock:
            attempted_at = utc_now()
            try:
                async with self.session_factory() as db:
                    state = await db.get(MikroTikLogExportState, self.router_key)
                    if state is None:
                        state = MikroTikLogExportState(router_key=self.router_key, target_path=str(self.path),
                                                      last_sequence=0, last_written_count=0, gap_count=0)
                        db.add(state)
                    events = (await db.scalars(select(MikroTikLogEvent).where(
                        MikroTikLogEvent.router_key == self.router_key,
                        MikroTikLogEvent.sequence > state.last_sequence)
                        .order_by(MikroTikLogEvent.sequence).limit(BATCH_SIZE))).all()
                    entries = [(event.sequence, wazuh_json_preview(event)) for event in events]
                    before, cursor, written = await asyncio.to_thread(_append_jsonl, self.path, self.router_key,
                                                                       state.last_sequence, entries)
                    previous = before
                    gaps = 0
                    for sequence, _ in entries:
                        if sequence > before:
                            gaps += sequence > previous + 1
                            previous = sequence
                    if gaps:
                        state.gap_count += gaps
                        state.last_gap_at = attempted_at
                    state.target_path = str(self.path)
                    state.last_sequence = cursor
                    state.last_attempt_at = attempted_at
                    state.last_success_at = attempted_at
                    state.last_error = None
                    state.last_written_count = written
                    await db.commit()
                return {"router": self.router_key, "written": written, "cursor": cursor,
                        "polled_at": iso_utc(attempted_at)}
            except Exception as exc:
                await self._record_error(attempted_at, type(exc).__name__)
                raise

    async def _record_error(self, at, error_type: str) -> None:
        async with self.session_factory() as db:
            state = await db.get(MikroTikLogExportState, self.router_key)
            if state is None:
                state = MikroTikLogExportState(router_key=self.router_key, target_path=str(self.path),
                                              last_sequence=0, last_written_count=0, gap_count=0)
                db.add(state)
            state.last_attempt_at = at
            state.last_error = f"No se pudo exportar a JSONL ({error_type})"
            await db.commit()

    async def run(self) -> None:
        while True:
            try:
                stats = await self.poll_once()
                if stats["written"]:
                    logger.info("mikrotik_wazuh_jsonl_exported", **stats)
                delay = 0 if stats["written"] == BATCH_SIZE else self.settings.mikrotik_log_wazuh_export_poll_seconds
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("mikrotik_wazuh_jsonl_export_failed", router=self.router_key,
                               error_type=type(exc).__name__)
                delay = self.settings.mikrotik_log_wazuh_export_poll_seconds
            await asyncio.sleep(delay)
