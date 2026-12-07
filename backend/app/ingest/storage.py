"""Raw event storage, server health and the silence check (WP-07).

`DbSink` is the receiver's production sink. Per batch, in one transaction:
1. parse each message with its log-source parser (a failing parser marks only
   that line `error`);
2. redact secrets from the message and string fields;
3. insert into `raw_events`, skipping duplicates (same server, timestamp and
   redacted content -> same `dedup_key`);
4. bump `servers.last_seen_at`, and flip `silent` servers back to `active`
   (audited as `server.resumed`).

`mark_silent_servers` runs in the worker and flips active servers that have
been quiet longer than their threshold to `silent` (audited as `server.silent`).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, sessionmaker

from app.audit import Actor, EventType, record
from app.core.redaction import redact, redact_string
from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.ingest.normalize import IGNORED_ACTIONS
from app.ingest.parsers import parse_event
from app.ingest.sink import ReceivedMessage
from app.ingest.trust import apply_sender_trust, sender_uid
from app.models import Event, ParseStatus, RawEvent, Server, ServerStatus

SYSTEM_ACTOR = Actor.system("ingest")
MAX_FIELDS_JSON = 16 * 1024


def dedup_key(server_id: uuid.UUID, event_time: datetime | None, message: str) -> str:
    stamp = event_time.isoformat() if event_time else "-"
    return hashlib.sha256(f"{server_id}|{stamp}|{message}".encode()).hexdigest()


def build_row(msg: ReceivedMessage) -> dict[str, Any]:
    p = msg.parsed
    uid = sender_uid(p.structured_data)
    result = apply_sender_trust(p.app_name, uid, parse_event(p), IGNORED_ACTIONS)
    message = redact_string(p.message)
    fields: dict[str, Any] = redact(result.fields)
    if uid is not None and uid != 0:
        fields["sender_uid"] = uid
    if len(json.dumps(fields)) > MAX_FIELDS_JSON:
        fields = {"_dropped": "fields too large"}
    return {
        "tenant_id": msg.tenant_id,
        "server_id": msg.server_id,
        "received_at": msg.received_at,
        "event_time": p.timestamp,
        "facility": p.facility,
        "severity": p.severity,
        "syslog_format": p.format,
        "reported_hostname": p.hostname,
        "program": p.app_name,
        "procid": p.procid,
        "message": message,
        "truncated": msg.truncated,
        "parse_status": ParseStatus(result.status),
        "parser": result.parser,
        "action": result.action,
        "fields": fields,
        "dedup_key": dedup_key(msg.server_id, p.timestamp, message),
    }


@dataclass
class SinkStats:
    inserted: int = 0
    duplicates: int = 0
    by_status: Counter[str] = field(default_factory=Counter)
    max_lag_s: float = 0.0


def store_batch(session: Session, batch: Sequence[ReceivedMessage]) -> SinkStats:
    """Store one batch (any mix of tenants) in the caller's transaction."""
    stats = SinkStats()
    if not batch:
        return stats
    rows = [build_row(m) for m in batch]
    for row in rows:
        stats.by_status[row["parse_status"].value] += 1
        if row["event_time"] is not None:
            lag = (row["received_at"] - row["event_time"]).total_seconds()
            stats.max_lag_s = max(stats.max_lag_s, lag)
    # Rows from several tenants in one statement: each row carries the tenant
    # from its sender's certificate, so this insert is deliberately unscoped.
    result = session.execute(
        insert(RawEvent)
        .values(rows)
        .on_conflict_do_nothing(constraint="uq_raw_events_tenant_id_server_id_dedup_key")
        .returning(RawEvent.id),
        execution_options={UNSCOPED_OPTION: True},
    )
    stats.inserted = len(result.all())
    stats.duplicates = len(rows) - stats.inserted

    last_seen: dict[tuple[uuid.UUID, uuid.UUID], datetime] = {}
    for m in batch:
        key = (m.tenant_id, m.server_id)
        last_seen[key] = max(last_seen.get(key, m.received_at), m.received_at)
    for (tenant_id, server_id), seen in last_seen.items():
        session.execute(
            update(Server)
            .where(Server.id == server_id)
            .where((Server.last_seen_at.is_(None)) | (Server.last_seen_at < seen))
            .values(last_seen_at=seen),
            execution_options={TENANT_OPTION: tenant_id},
        )
        resumed = session.execute(
            update(Server)
            .where(Server.id == server_id, Server.status == ServerStatus.SILENT)
            .values(status=ServerStatus.ACTIVE)
            .returning(Server.id),
            execution_options={TENANT_OPTION: tenant_id},
        ).first()
        if resumed is not None:
            record(
                session,
                tenant_id,
                actor=SYSTEM_ACTOR,
                event_type=EventType.SERVER_RESUMED,
                target=f"server:{server_id}",
                payload={"last_seen_at": seen.isoformat()},
            )
            health_event(
                session, server_id, tenant_id, "server_resumed", seen,
                {"last_seen_at": seen.isoformat()},
            )  # fmt: skip
    return stats


class DbSink:
    """Receiver sink writing to Postgres. Runs the blocking DB work in a thread."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._factory = session_factory
        self.totals: Counter[str] = Counter()
        self.max_lag_s = 0.0

    def _write(self, batch: Sequence[ReceivedMessage]) -> SinkStats:
        with self._factory() as session:
            stats = store_batch(session, batch)
            session.commit()
        return stats

    async def write(self, batch: Sequence[ReceivedMessage]) -> None:
        stats = await asyncio.to_thread(self._write, batch)
        self.totals["inserted"] += stats.inserted
        self.totals["duplicates"] += stats.duplicates
        for k, v in stats.by_status.items():
            self.totals[k] += v
        self.max_lag_s = max(self.max_lag_s, stats.max_lag_s)

    def summary(self) -> dict[str, object]:
        out: dict[str, object] = dict(self.totals)
        out["max_lag_s"] = round(self.max_lag_s, 3)
        return out


# --- silence check (worker) ------------------------------------------------------------------
def mark_silent_servers(session: Session, now: datetime) -> list[uuid.UUID]:
    """Flip active servers that have been quiet past their threshold to `silent`."""
    candidates = session.scalars(
        select(Server).where(Server.status == ServerStatus.ACTIVE),
        execution_options={UNSCOPED_OPTION: True},  # the job covers every tenant
    ).all()
    flipped: list[uuid.UUID] = []
    for server in candidates:
        reference = server.last_seen_at or server.enrolled_at
        if reference is None:
            continue
        quiet = now - reference
        if quiet <= timedelta(seconds=server.silence_threshold_s):
            continue
        server.status = ServerStatus.SILENT
        payload = {
            "last_seen_at": server.last_seen_at.isoformat() if server.last_seen_at else None,
            "quiet_s": int(quiet.total_seconds()),
            "threshold_s": server.silence_threshold_s,
        }
        record(
            session,
            server.tenant_id,
            actor=SYSTEM_ACTOR,
            event_type=EventType.SERVER_SILENT,
            target=f"server:{server.id}",
            payload=payload,
        )
        health_event(session, server.id, server.tenant_id, "server_silent", now, payload)
        flipped.append(server.id)
    session.flush()
    return flipped


# --- health views ----------------------------------------------------------------------------
@dataclass(frozen=True)
class ServerHealth:
    server_id: uuid.UUID
    name: str
    status: str
    last_seen_at: datetime | None
    messages: int
    unknown: int
    errors: int
    window_s: int

    @property
    def per_minute(self) -> float:
        return self.messages * 60 / self.window_s

    @property
    def parse_failure_rate(self) -> float:
        return (self.unknown + self.errors) / self.messages if self.messages else 0.0


def server_health(
    session: Session, tenant_id: uuid.UUID, now: datetime, window_s: int = 900
) -> list[ServerHealth]:
    scope = {TENANT_OPTION: tenant_id}
    since = now - timedelta(seconds=window_s)
    counts = {
        (row.server_id, row.parse_status): row.n
        for row in session.execute(
            select(RawEvent.server_id, RawEvent.parse_status, func.count().label("n"))
            .where(RawEvent.received_at >= since)
            .group_by(RawEvent.server_id, RawEvent.parse_status),
            execution_options=scope,
        )
    }
    servers = session.scalars(select(Server).order_by(Server.name), execution_options=scope).all()
    out = []
    for s in servers:
        parsed_n = counts.get((s.id, ParseStatus.PARSED), 0)
        unknown = counts.get((s.id, ParseStatus.UNKNOWN), 0)
        errors = counts.get((s.id, ParseStatus.ERROR), 0)
        out.append(
            ServerHealth(
                s.id,
                s.name,
                s.status.value,
                s.last_seen_at,
                parsed_n + unknown + errors,
                unknown,
                errors,
                window_s,
            )
        )
    return out


def unknown_by_program(
    session: Session, tenant_id: uuid.UUID, since: datetime
) -> list[tuple[str, str, int]]:
    """(program, status, count) for lines that weren't parsed, most frequent first."""
    rows = session.execute(
        select(RawEvent.program, RawEvent.parse_status, func.count().label("n"))
        .where(RawEvent.parse_status != ParseStatus.PARSED, RawEvent.received_at >= since)
        .group_by(RawEvent.program, RawEvent.parse_status)
        .order_by(func.count().desc()),
        execution_options={TENANT_OPTION: tenant_id},
    )
    return [(r.program or "-", r.parse_status.value, r.n) for r in rows]


def health_event(
    session: Session,
    server_id: uuid.UUID,
    tenant_id: uuid.UUID,
    kind: str,
    at: datetime,
    details: dict[str, Any],
    dedup: str | None = None,
) -> None:
    """A Bastion-generated event (`server_silent`, `server_resumed`) that rules can read.

    Source `bastion`: these come from our own clock and state, not from log content.
    `dedup` (default: the time) keeps one event per value, e.g. per hour.
    """
    once = dedup if dedup is not None else at.isoformat()
    key = hashlib.sha256(f"{server_id}|bastion|{kind}|{once}".encode()).hexdigest()
    session.execute(
        insert(Event)
        .values(
            tenant_id=tenant_id,
            server_id=server_id,
            event_key=key,
            schema_version=1,
            time=at,
            received_at=at,
            source="bastion",
            category="logging",
            type=kind,
            outcome="unknown",
            details=details,
            raw_refs=[],
        )
        .on_conflict_do_nothing(constraint="uq_events_tenant_id_event_key"),
        execution_options={TENANT_OPTION: tenant_id},
    )
