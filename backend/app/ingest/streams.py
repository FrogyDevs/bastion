"""Log stream check: is a server still sending everything it should? (F2)

The 2026-12-06 attack simulation showed that a root attacker can drop just the
auth lines with one rsyslog filter (`if $syslogfacility-text == "auth" then
stop`). Heartbeats keep arriving, so the server never goes silent.

The heartbeat (server-kit/enroll.sh, every 5 minutes) therefore sends:
- `alive ... cfg=<hash> seq=<n>` on daemon, where `cfg` hashes the server's
  rsyslog and journald configuration;
- `canary seq=<n> fac=<name>` on auth, authpriv and cron (the name keeps the three
  lines distinct, so storage does not drop two as duplicates).

This job runs in the worker, per active server, and writes Bastion events
(source `bastion`) that R10 alerts on:
- `log_stream_blocked`: heartbeats arrive, canaries on a facility do not;
- `heartbeat_missing`: other lines arrive, heartbeats stopped;
- `logging_config_changed`: the `cfg` hash changed between two heartbeats.

Heartbeat lines are server content. With sender trust (app.ingest.trust) only
root can send them; they are only ever used to raise an alert, never to
suppress one.
"""

from __future__ import annotations

import itertools
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.ingest.parsers import HEARTBEAT_PROGRAM
from app.ingest.storage import health_event
from app.models import RawEvent, Server, ServerStatus

WINDOW = timedelta(minutes=20)  # four heartbeats
SETTLE = timedelta(minutes=2)  # canaries of the newest heartbeat may still be in flight
HISTORY = timedelta(hours=24)
FLOWING = timedelta(minutes=10)  # "other lines still arrive"
MIN_HEARTBEATS = 2
# syslog facility codes of the canaries (RFC 5424): auth, authpriv, cron.
CANARY_FACILITIES = {4: "auth", 10: "authpriv", 9: "cron"}
ALIVE_ACTIONS = ("heartbeat", "lines_lost")


@dataclass(frozen=True)
class StreamFinding:
    server_id: uuid.UUID
    kind: str


def _hour(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


def _heartbeat_rows(
    session: Session, server: Server, since: datetime, until: datetime
) -> list[Any]:
    return list(
        session.execute(
            select(RawEvent.received_at, RawEvent.facility, RawEvent.action, RawEvent.fields)
            .where(
                RawEvent.server_id == server.id,
                RawEvent.program == HEARTBEAT_PROGRAM,
                RawEvent.parser == "heartbeat",
                RawEvent.received_at > since,
                RawEvent.received_at <= until,
            )
            .order_by(RawEvent.received_at, RawEvent.id),
            execution_options={TENANT_OPTION: server.tenant_id},
        )
    )


def _previous_cfg(
    session: Session, server: Server, before: datetime
) -> tuple[datetime, str] | None:
    row = session.execute(
        select(RawEvent.received_at, RawEvent.fields["cfg"].astext)
        .where(
            RawEvent.server_id == server.id,
            RawEvent.program == HEARTBEAT_PROGRAM,
            RawEvent.parser == "heartbeat",
            RawEvent.action.in_(ALIVE_ACTIONS),
            RawEvent.fields["cfg"].astext.is_not(None),
            RawEvent.received_at <= before,
            RawEvent.received_at > before - HISTORY,
        )
        .order_by(RawEvent.received_at.desc(), RawEvent.id.desc())
        .limit(1),
        execution_options={TENANT_OPTION: server.tenant_id},
    ).first()
    return (row[0], row[1]) if row is not None and row[1] else None


def _last_heartbeat(session: Session, server: Server, now: datetime) -> datetime | None:
    value: datetime | None = session.scalar(
        select(func.max(RawEvent.received_at)).where(
            RawEvent.server_id == server.id,
            RawEvent.program == HEARTBEAT_PROGRAM,
            RawEvent.parser == "heartbeat",
            RawEvent.action.in_(ALIVE_ACTIONS),
            RawEvent.received_at > now - HISTORY,
            RawEvent.received_at <= now,
        ),
        execution_options={TENANT_OPTION: server.tenant_id},
    )
    return value


def check_server(session: Session, server: Server, now: datetime) -> list[StreamFinding]:
    """Check one server and record what is wrong as Bastion events."""
    start = max(now - WINDOW, server.enrolled_at or now - WINDOW)
    rows = _heartbeat_rows(session, server, start, now)
    alive = [r for r in rows if r.action in ALIVE_ACTIONS]
    findings: list[StreamFinding] = []

    def note(kind: str, at: datetime, details: dict[str, Any], hourly: bool = False) -> None:
        # Hourly findings carry the time they were found and are written once per hour.
        dedup = _hour(at).isoformat() if hourly else None
        health_event(session, server.id, server.tenant_id, kind, at, details, dedup)
        findings.append(StreamFinding(server.id, kind))

    # 1. Heartbeats stopped while other lines still arrive.
    if not alive:
        flowing = server.last_seen_at is not None and server.last_seen_at > now - FLOWING
        last = _last_heartbeat(session, server, now) if flowing else None
        if last is not None and last <= now - WINDOW:
            note("heartbeat_missing", now, {"last_heartbeat_at": last.isoformat()}, hourly=True)
        return findings

    # 2. Canaries missing on a facility for the latest heartbeats (newer kits send a seq).
    # Each heartbeat is matched with the canaries of its own run, so a filter shows up
    # after two heartbeats, not once older canaries have left the window.
    settled = [
        r for r in alive if r.received_at <= now - SETTLE and r.fields.get("seq") is not None
    ][-MIN_HEARTBEATS:]
    if len(settled) >= MIN_HEARTBEATS:
        seen = {(r.fields.get("seq"), r.facility) for r in rows if r.action == "canary"}
        missing = [
            name
            for code, name in CANARY_FACILITIES.items()
            if all((r.fields["seq"], code) not in seen for r in settled)
        ]
        if missing:
            note(
                "log_stream_blocked",
                now,
                {"facilities": missing, "heartbeats": len(settled)},
                hourly=True,
            )

    # 3. The logging configuration hash changed.
    with_cfg = [(r.received_at, str(r.fields["cfg"])) for r in alive if r.fields.get("cfg")]
    if with_cfg:
        previous = _previous_cfg(session, server, with_cfg[0][0] - timedelta(microseconds=1))
        sequence = ([previous] if previous else []) + with_cfg
        for (_, old), (at, new) in itertools.pairwise(sequence):
            if old != new:
                note("logging_config_changed", at, {"previous": old, "current": new})
    return findings


def check_log_streams(session: Session, now: datetime) -> list[StreamFinding]:
    """Run the stream check for every active server (all tenants). Caller commits."""
    servers = session.scalars(
        # Fresh servers too: each check needs heartbeats of its own first, and lines from
        # before the (re-)enrollment are never read (see `start` in check_server).
        select(Server).where(Server.status == ServerStatus.ACTIVE, Server.enrolled_at.is_not(None)),
        execution_options={UNSCOPED_OPTION: True},  # the job covers every tenant
    ).all()
    findings: list[StreamFinding] = []
    for server in servers:
        findings.extend(check_server(session, server, now))
    return findings
