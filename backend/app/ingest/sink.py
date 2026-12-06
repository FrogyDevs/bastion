"""Where accepted messages go after the receiver.

The receiver hands batches to a `MessageSink`. WP-06 ships an in-memory sink
(tests) and a counting sink; WP-07 adds the database sink (`raw_events`).
A sink that raises is retried with the same batch, so accepted messages are
not dropped when storage is slow or briefly down.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from app.ingest.syslog import SyslogMessage

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ReceivedMessage:
    """One accepted message. Identity fields come from the verified certificate only."""

    tenant_id: uuid.UUID
    server_id: uuid.UUID
    connection_id: str
    received_at: datetime
    raw: str  # decoded, size-capped; untrusted
    truncated: bool
    original_size: int
    parsed: SyslogMessage
    # Set once the message is stored; RELP acknowledges it only then (receiver.py).
    stored: asyncio.Future[None] | None = field(default=None, compare=False, repr=False)


class MessageSink(Protocol):
    async def write(self, batch: Sequence[ReceivedMessage]) -> None: ...


class MemorySink:
    """Keeps everything in memory. For tests and the replay demo."""

    def __init__(self, delay_s: float = 0.0) -> None:
        self.messages: list[ReceivedMessage] = []
        self.delay_s = delay_s
        self.event = asyncio.Event()

    async def write(self, batch: Sequence[ReceivedMessage]) -> None:
        if self.delay_s:
            await asyncio.sleep(self.delay_s)
        self.messages.extend(batch)
        self.event.set()

    def for_server(self, server_id: uuid.UUID) -> list[ReceivedMessage]:
        return [m for m in self.messages if m.server_id == server_id]


class CountingSink:
    """Counts messages per server and logs a summary (no message content)."""

    def __init__(self) -> None:
        self.per_server: Counter[uuid.UUID] = Counter()

    async def write(self, batch: Sequence[ReceivedMessage]) -> None:
        for m in batch:
            self.per_server[m.server_id] += 1

    def summary(self) -> dict[str, int]:
        return {str(k): v for k, v in self.per_server.items()}
