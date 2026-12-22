from __future__ import annotations

import asyncio
from collections import deque
from typing import Any

from fastapi import WebSocket

from .db import utc_now_iso
from .schemas import WsEvent, WsEventType


class WsEventHub:
    """Broadcasts typed SecAudit Studio WebSocket events and keeps recent history."""

    def __init__(self, history_size: int = 200) -> None:
        self._clients: set[WebSocket] = set()
        self._history: deque[WsEvent] = deque(maxlen=history_size)
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        async with self._lock:
            self._clients.add(ws)
            snapshot = list(self._history)[-25:]
        for ev in snapshot:
            try:
                await ws.send_text(ev.model_dump_json())
            except Exception:
                break

    async def disconnect(self, ws: WebSocket) -> None:
        async with self._lock:
            self._clients.discard(ws)

    async def emit(
        self,
        event_type: WsEventType,
        payload: dict[str, Any],
        *,
        job_id: str | None = None,
    ) -> WsEvent:
        ev = WsEvent(
            event=event_type,
            timestamp_utc=utc_now_iso(),
            job_id=job_id,
            payload=payload,
        )
        raw = ev.model_dump_json()
        async with self._lock:
            self._history.append(ev)
            clients = list(self._clients)

        dead: list[WebSocket] = []
        for client in clients:
            try:
                await client.send_text(raw)
            except Exception:
                dead.append(client)

        if dead:
            async with self._lock:
                for d in dead:
                    self._clients.discard(d)
        return ev

    def recent_events(self, limit: int = 50) -> list[WsEvent]:
        return list(self._history)[-limit:]
