"""The "Test" button on a server (WP-23): is it set up and forwarding as it should?

Read-only: every check comes from what Bastion already stored (certificate,
last line received, heartbeats, the stream check's findings). Nothing is sent
to the server, so the test is safe to run at any time and by any user.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION
from app.ingest.parsers import HEARTBEAT_PROGRAM
from app.models import Event, RawEvent, Server, ServerStatus

STREAM_PROBLEMS = ("log_stream_blocked", "logging_config_changed", "heartbeat_missing")
HEARTBEAT_MAX_AGE = timedelta(minutes=15)
PROBLEM_WINDOW = timedelta(hours=1)
CERT_WARN = timedelta(days=30)

Result = Literal["ok", "warn", "fail", "skip"]


@dataclass(frozen=True)
class Check:
    id: str
    result: Result
    message: str


def _age(now: datetime, then: datetime) -> str:
    s = int((now - then).total_seconds())
    if s < 120:
        return f"{max(s, 0)} s"
    if s < 7200:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s // 3600} h"
    return f"{s // 86400} days"


def server_checks(
    session: Session, tenant_id: uuid.UUID, server_id: uuid.UUID, now: datetime
) -> list[Check]:
    scope = {TENANT_OPTION: tenant_id}
    server = session.scalars(
        select(Server).where(Server.id == server_id, Server.tenant_id == tenant_id),
        execution_options=scope,
    ).one_or_none()
    if server is None:
        raise LookupError("server not found")
    if server.status == ServerStatus.REVOKED:
        return [Check("enrolled", "fail", "Revoked: its certificate is no longer accepted.")]
    if server.status == ServerStatus.PENDING or server.cert_not_after is None:
        return [
            Check(
                "enrolled",
                "fail",
                "Not enrolled yet: create an install command and run it on the server.",
            )
        ]

    out = [Check("enrolled", "ok", "Enrolled with a client certificate.")]
    left = server.cert_not_after - now
    if left <= timedelta(0):
        out.append(Check("certificate", "fail", "The certificate has expired: enroll again."))
    elif left < CERT_WARN:
        out.append(
            Check(
                "certificate",
                "warn",
                f"The certificate expires in {left.days} days: enroll again soon.",
            )
        )
    else:
        out.append(Check("certificate", "ok", f"Certificate valid for {left.days} more days."))

    threshold = timedelta(seconds=server.silence_threshold_s)
    if server.last_seen_at is None:
        out.append(Check("logs", "fail", "No log lines received yet."))
    elif now - server.last_seen_at > threshold:
        out.append(
            Check("logs", "fail", f"Silent: last line {_age(now, server.last_seen_at)} ago.")
        )
    else:
        out.append(Check("logs", "ok", f"Last line {_age(now, server.last_seen_at)} ago."))

    beat = session.scalar(
        select(RawEvent.received_at)
        .where(
            RawEvent.tenant_id == tenant_id,
            RawEvent.server_id == server.id,
            RawEvent.program == HEARTBEAT_PROGRAM,
            RawEvent.received_at >= now - timedelta(days=2),
        )
        .order_by(RawEvent.received_at.desc())
        .limit(1),
        execution_options=scope,
    )
    if beat is None:
        out.append(
            Check(
                "heartbeat",
                "warn",
                "No heartbeat in two days: re-run the install command to add it.",
            )
        )
    elif now - beat > HEARTBEAT_MAX_AGE:
        out.append(Check("heartbeat", "fail", f"Last heartbeat {_age(now, beat)} ago."))
    else:
        out.append(Check("heartbeat", "ok", f"Last heartbeat {_age(now, beat)} ago."))

    problems = list(
        session.scalars(
            select(Event.type)
            .where(
                Event.tenant_id == tenant_id,
                Event.server_id == server.id,
                Event.source == "bastion",
                Event.type.in_(STREAM_PROBLEMS),
                Event.received_at >= now - PROBLEM_WINDOW,
            )
            .distinct(),
            execution_options=scope,
        )
    )
    if problems:
        names = ", ".join(sorted(p.replace("_", " ") for p in problems))
        out.append(Check("streams", "fail", f"In the last hour: {names}."))
    elif beat is not None:
        out.append(Check("streams", "ok", "Auth, authpriv and cron logs are arriving."))

    if server.ssh_host and server.ssh_host_key:
        out.append(
            Check(
                "response",
                "ok",
                f"Response actions connect to {server.ssh_host} (host key pinned).",
            )
        )
    else:
        out.append(
            Check("response", "skip", "Response actions not set up for this server (optional).")
        )
    return out


def checks_public(checks: list[Check]) -> dict[str, Any]:
    worst = "ok"
    for c in checks:
        if c.result == "fail":
            worst = "fail"
        elif c.result == "warn" and worst == "ok":
            worst = "warn"
    return {"result": worst, "checks": [asdict(c) for c in checks]}
