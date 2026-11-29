"""Admin command line, used until the authenticated admin API (WP-21) exists.

Run inside the api container, e.g.:
  docker compose -f deploy/docker-compose.yml exec api \
      python -m app.cli tenant create --name "Alpha AG" --slug alpha
  ... python -m app.cli server add --tenant alpha --name web1
  ... python -m app.cli server enroll --tenant alpha --name web1
  ... python -m app.cli server list --tenant alpha
  ... python -m app.cli server revoke --tenant alpha --name web1 --reason "decommissioned"

Every change is written to the audit log with actor `system:cli`.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.config import ConfigError, Settings, load_settings
from app.core.db import make_engine, make_session_factory
from app.core.keys import get_secretbox
from app.core.repositories import SettingRepository, TenantStore
from app.ingest.enrollment import (
    ServerRepository,
    ServerStateError,
    add_server,
    create_enrollment,
    revoke_server,
)
from app.ingest.normalize import recent_events
from app.ingest.retention import MAX_DAYS, MIN_DAYS, retention_days, valid_days
from app.ingest.retention import SETTING_KEY as RETENTION_KEY
from app.ingest.storage import server_health, unknown_by_program
from app.models import Tenant

CLI_ACTOR = Actor.system("cli")


class CliError(RuntimeError):
    pass


def _tenant(session: Session, slug: str) -> Tenant:
    tenant = TenantStore(session).get_by_slug(slug)
    if tenant is None:
        raise CliError(f"no tenant with slug {slug!r}")
    return tenant


def _server_id(session: Session, tenant: Tenant, name: str) -> uuid.UUID:
    server = ServerRepository(session, tenant.id).get_by_name(name)
    if server is None:
        raise CliError(f"no server named {name!r} in tenant {tenant.slug!r}")
    return server.id


def _printable(value: str, limit: int = 80) -> str:
    """Log content shown in a terminal: no control characters (escape sequences), capped."""
    return "".join(c if c.isprintable() else "?" for c in value[:limit])


def run(argv: Sequence[str], settings: Settings, session: Session) -> str:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="area", required=True)

    t = sub.add_parser("tenant").add_subparsers(dest="cmd", required=True)
    tc = t.add_parser("create")
    tc.add_argument("--name", required=True)
    tc.add_argument("--slug", required=True)
    t.add_parser("list")
    tr = t.add_parser("retention", help="show or set how long events are kept")
    tr.add_argument("--tenant", required=True)
    tr.add_argument("--days", type=int, default=None)

    s = sub.add_parser("server").add_subparsers(dest="cmd", required=True)
    sa = s.add_parser("add")
    sa.add_argument("--tenant", required=True)
    sa.add_argument("--name", required=True)
    sa.add_argument("--silence-threshold", type=int, default=900, help="seconds")
    se = s.add_parser("enroll", help="create a one-time install command")
    se.add_argument("--tenant", required=True)
    se.add_argument("--name", required=True)
    se.add_argument("--ttl", type=int, default=None, help="token lifetime in seconds")
    sl = s.add_parser("list")
    sl.add_argument("--tenant", required=True)
    sr = s.add_parser("revoke")
    sr.add_argument("--tenant", required=True)
    sr.add_argument("--name", required=True)
    sr.add_argument("--reason", required=True)
    sh = s.add_parser("health", help="last seen, message rate and parse failures")
    sh.add_argument("--tenant", required=True)
    sh.add_argument("--window", type=int, default=900, help="seconds")

    ing = sub.add_parser("ingest").add_subparsers(dest="cmd", required=True)
    iu = ing.add_parser("unknown", help="programs whose lines weren't parsed")
    iu.add_argument("--tenant", required=True)
    iu.add_argument("--hours", type=int, default=24)
    ie = ing.add_parser("events", help="most recent normalized events")
    ie.add_argument("--tenant", required=True)
    ie.add_argument("--limit", type=int, default=20)

    args = parser.parse_args(list(argv))

    if args.area == "tenant" and args.cmd == "create":
        tenant = TenantStore(session).create(name=args.name, slug=args.slug)
        record(
            session,
            tenant.id,
            actor=CLI_ACTOR,
            event_type=EventType.TENANT_CREATED,
            target=f"tenant:{tenant.id}",
            payload={"name": tenant.name, "slug": tenant.slug},
        )
        return f"created tenant {tenant.slug} ({tenant.id})"

    if args.area == "tenant" and args.cmd == "list":
        from sqlalchemy import select

        tenants = session.scalars(select(Tenant).order_by(Tenant.slug)).all()
        return "\n".join(f"{x.slug}\t{x.name}\t{x.id}" for x in tenants) or "(no tenants)"

    tenant = _tenant(session, args.tenant)

    if args.area == "tenant" and args.cmd == "retention":
        current = retention_days(session, tenant.id, settings.retention_days_default)
        if args.days is None:
            return f"{tenant.slug}: events are kept {current} days"
        if valid_days(args.days) is None:
            raise CliError(f"--days must be between {MIN_DAYS} and {MAX_DAYS}")
        SettingRepository(session, tenant.id).set_value(RETENTION_KEY, args.days)
        record(
            session,
            tenant.id,
            actor=CLI_ACTOR,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant.id}",
            payload={"key": RETENTION_KEY, "old": current, "new": args.days},
        )
        return f"{tenant.slug}: events are kept {args.days} days (was {current})"

    if args.cmd == "add":
        server = add_server(
            session,
            tenant.id,
            name=args.name,
            actor=CLI_ACTOR,
            silence_threshold_s=args.silence_threshold,
        )
        return f"added server {server.name} ({server.id}); next: server enroll"

    if args.cmd == "enroll":
        server_id = _server_id(session, tenant, args.name)
        offer = create_enrollment(
            session,
            settings,
            get_secretbox(settings),
            tenant.id,
            server_id,
            actor=CLI_ACTOR,
            ttl_s=args.ttl,
        )
        return (
            f"Run this once as a sudo-capable user on {args.name} "
            f"(valid until {offer.expires_at:%Y-%m-%d %H:%M} UTC, single use):\n\n"
            f"{offer.command}\n\n"
            "Add --with-auditd at the end for exec and file-change visibility."
        )

    if args.cmd == "list":
        from app.models import Server

        rows = []
        for x in ServerRepository(session, tenant.id).list(order_by=[Server.name]):
            valid = f"{x.cert_not_after:%Y-%m-%d}" if x.cert_not_after else "-"
            rows.append(f"{x.name}\t{x.status.value}\t{x.reported_hostname or '-'}\t{valid}")
        return "name\tstatus\thostname\tcert valid until\n" + "\n".join(rows)

    if args.cmd == "health":
        now = datetime.now(UTC)
        lines = ["name\tstatus\tlast seen (UTC)\tmsgs/min\tunparsed %"]
        for h in server_health(session, tenant.id, now, window_s=args.window):
            seen = f"{h.last_seen_at:%Y-%m-%d %H:%M:%S}" if h.last_seen_at else "never"
            lines.append(
                f"{h.name}\t{h.status}\t{seen}\t{h.per_minute:.1f}\t"
                f"{h.parse_failure_rate * 100:.1f}"
            )
        return "\n".join(lines)

    if args.area == "ingest" and args.cmd == "unknown":
        since = datetime.now(UTC) - timedelta(hours=args.hours)
        unknown_rows = unknown_by_program(session, tenant.id, since)
        return "program\tstatus\tcount\n" + "\n".join(f"{p}\t{s}\t{n}" for p, s, n in unknown_rows)

    if args.area == "ingest" and args.cmd == "events":
        lines = ["time (UTC)\tserver\ttype\toutcome\tactor\tsource ip\ttarget"]
        for e, name in recent_events(session, tenant.id, limit=max(1, min(args.limit, 500))):
            target = e.target_user or e.target_package or e.target_unit or e.target_file or "-"
            lines.append(
                f"{e.time:%Y-%m-%d %H:%M:%S}\t{name}\t{e.type}\t{e.outcome}\t"
                f"{_printable(e.actor_user or '-')}\t{e.src_ip or '-'}\t{_printable(target)}"
            )
        return "\n".join(lines)

    if args.cmd == "revoke":
        server_id = _server_id(session, tenant, args.name)
        server = revoke_server(
            session,
            tenant.id,
            server_id,
            actor=CLI_ACTOR,
            reason=args.reason,
        )
        return f"revoked server {server.name}; its certificate is no longer accepted"

    raise CliError("unknown command")


def main(argv: Sequence[str] | None = None) -> int:
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    engine = make_engine(settings.database_url.get_secret_value())
    with make_session_factory(engine)() as session:
        try:
            output = run(sys.argv[1:] if argv is None else argv, settings, session)
            session.commit()
        except (CliError, ConfigError, LookupError, ServerStateError, ValueError) as exc:
            session.rollback()
            print(f"error: {exc}", file=sys.stderr)
            return 1
    engine.dispose()
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
