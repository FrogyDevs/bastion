"""Admin command line, used until the authenticated admin API (WP-21) exists.

Run inside the api container, e.g.:
  docker compose -f deploy/docker-compose.yml exec api \
      python -m app.cli tenant create --name "Alpha AG" --slug alpha
  ... python -m app.cli server add --tenant alpha --name web1
  ... python -m app.cli server enroll --tenant alpha --name web1
  ... python -m app.cli server list --tenant alpha
  ... python -m app.cli server revoke --tenant alpha --name web1 --reason "decommissioned"

Every change is written to the audit log with actor `system:cli`; approval decisions
(`proposals ...`) are recorded with the admin given in `--as` as the actor.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.auth.credentials import PasswordPolicyError
from app.auth.service import enroll_totp, remove_totp, set_password
from app.core.config import ConfigError, Settings, load_settings
from app.core.db import make_engine, make_session_factory
from app.core.keys import get_secretbox
from app.core.repositories import SettingRepository, TenantStore
from app.core.tenancy import TENANT_OPTION
from app.core.users import UserError, add_user, get_user, list_users, update_user
from app.detect.engine import (
    RULES_SETTING,
    load_rule_configs,
    recent_alerts,
    validate_override,
)
from app.detect.incidents import change_status, incident_with_alerts, recent_incidents
from app.detect.rules import ALL_RULES
from app.enrich.context import set_protected_accounts, set_server_context
from app.enrich.importer import ImportPlan, Source, run_import
from app.enrich.store import EnrichmentDB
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
from app.models import (
    OPEN_PROPOSALS,
    ActionProposal,
    ActionRun,
    IncidentStatus,
    ProposalStatus,
    RunStatus,
    Tenant,
)
from app.respond import approvals
from app.respond.approvals import ApprovalError, list_proposals
from app.respond.executor import Executor, list_runs
from app.respond.settings import response_settings, set_response_settings
from app.respond.ssh import (
    OpenSshTransport,
    SshConfigError,
    Transport,
    configure_server_ssh,
    ensure_executor_key,
)

CLI_ACTOR = Actor.system("cli")


def read_secret() -> str:
    """A password from the terminal (asked twice) or the first line of stdin. Never argv,
    so it does not end up in shell history or the process list."""
    if sys.stdin.isatty():
        first = getpass.getpass("New password: ")
        if getpass.getpass("Again: ") != first:
            raise CliError("the passwords do not match")
        return first
    return sys.stdin.readline().rstrip("\r\n")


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


def run(
    argv: Sequence[str], settings: Settings, session: Session, transport: Transport | None = None
) -> str:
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
    rl = sub.add_parser("rules").add_subparsers(dest="cmd", required=True)
    rll = rl.add_parser("list", help="rules with this tenant's effective config")
    rll.add_argument("--tenant", required=True)
    rls = rl.add_parser("set", help="override a rule, e.g. --config '{\"enabled\": false}'")
    rls.add_argument("--tenant", required=True)
    rls.add_argument("--rule", required=True)
    rls.add_argument("--config", required=True, help="JSON object; replaces the override")

    al = sub.add_parser("alerts").add_subparsers(dest="cmd", required=True)
    all_ = al.add_parser("list", help="most recent alerts")
    all_.add_argument("--tenant", required=True)
    all_.add_argument("--limit", type=int, default=20)

    inc = sub.add_parser("incidents").add_subparsers(dest="cmd", required=True)
    incl = inc.add_parser("list", help="most recent incidents")
    incl.add_argument("--tenant", required=True)
    incl.add_argument("--limit", type=int, default=20)
    incs = inc.add_parser("show", help="one incident and its alerts")
    incs.add_argument("--tenant", required=True)
    incs.add_argument("--id", required=True)
    inct = inc.add_parser("status", help="move an incident: investigating, resolved, ...")
    inct.add_argument("--tenant", required=True)
    inct.add_argument("--id", required=True)
    inct.add_argument("--to", required=True, choices=[s.value for s in IncidentStatus])
    inct.add_argument("--note", default="")

    ie = ing.add_parser("events", help="most recent normalized events")
    ie.add_argument("--tenant", required=True)
    ie.add_argument("--limit", type=int, default=20)

    tp = t.add_parser("protected", help="accounts responses never touch (root, bastion + these)")
    tp.add_argument("--tenant", required=True)
    tp.add_argument("--add", action="append", default=[])
    tp.add_argument("--remove", action="append", default=[])

    trs = t.add_parser("response", help="show or change response settings (off by default)")
    trs.add_argument("--tenant", required=True)
    trs.add_argument("--enable", dest="enabled", action="store_true", default=None)
    trs.add_argument("--disable", dest="enabled", action="store_false")
    trs.add_argument("--dry-run", dest="dry_run", choices=["on", "off"], default=None)
    trs.add_argument("--protected-networks", default=None, help="comma-separated CIDRs")
    trs.add_argument("--soc-networks", default=None, help="comma-separated CIDRs")
    trs.add_argument("--per-hour", type=int, default=None)
    trs.add_argument("--per-server-per-hour", type=int, default=None)
    trs.add_argument("--isolate-per-hour", type=int, default=None)
    trs.add_argument(
        "--proposal-ttl",
        dest="proposal_ttl_minutes",
        type=int,
        default=None,
        help="minutes until an unapproved proposal expires",
    )
    trs.add_argument(
        "--execute-within",
        dest="execute_within_minutes",
        type=int,
        default=None,
        help="minutes an approved action may wait before it expires",
    )
    trs.add_argument(
        "--second-approval",
        choices=["on", "off"],
        default=None,
        help="high-risk actions need a second admin",
    )

    tk = t.add_parser("executor-key", help="the SSH public key to install for response actions")
    tk.add_argument("--tenant", required=True)
    tk.add_argument("--rotate", action="store_true", help="replace the key (reinstall on servers)")

    ss = s.add_parser("ssh", help="show or set where response actions connect (host key pinned)")
    ss.add_argument("--tenant", required=True)
    ss.add_argument("--name", required=True)
    ss.add_argument("--host", default=None)
    ss.add_argument("--port", type=int, default=None)
    ss.add_argument("--host-key", default=None, help="contents of ssh_host_ed25519_key.pub")

    ac = sub.add_parser("actions").add_subparsers(dest="cmd", required=True)
    acl = ac.add_parser("list", help="approved and executed response actions")
    acl.add_argument("--tenant", required=True)
    acl.add_argument("--incident", default=None)

    prp = sub.add_parser("proposals", help="the approval workflow (only admins decide)")
    pr = prp.add_subparsers(dest="cmd", required=True)
    prl = pr.add_parser("list", help="proposed actions and their state")
    prl.add_argument("--tenant", required=True)
    prl.add_argument("--incident", default=None)
    prl.add_argument("--open", action="store_true", help="only those still awaiting a decision")
    for name, text in (("approve", "approve (a second admin may be needed)"),
                       ("reject", "reject with a note"),
                       ("execute", "run an approved action (or retry a failed one)"),
                       ("undo", "revert a done action")):  # fmt: skip
        p = pr.add_parser(name, help=text)
        p.add_argument("--tenant", required=True)
        p.add_argument("--id", required=True)
        p.add_argument("--as", dest="as_user", required=True, metavar="EMAIL",
                       help="the admin taking this decision")  # fmt: skip
        if name in ("approve", "undo"):
            p.add_argument("--confirm", action="store_true", help="needed for high-risk actions")
        if name in ("approve", "reject"):
            p.add_argument("--note", default=None)
        if name == "approve":
            p.add_argument("--execute", action="store_true", help="run it right after approval")

    usp = sub.add_parser("user", help="tenant accounts (admins approve actions)")
    us = usp.add_subparsers(dest="cmd", required=True)
    usa = us.add_parser("add")
    usa.add_argument("--tenant", required=True)
    usa.add_argument("--email", required=True)
    usa.add_argument("--role", choices=["admin", "viewer"], required=True)
    usa.add_argument("--name", default=None)
    usu = us.add_parser("set")
    usu.add_argument("--tenant", required=True)
    usu.add_argument("--email", required=True)
    usu.add_argument("--role", choices=["admin", "viewer"], default=None)
    usu.add_argument("--active", choices=["yes", "no"], default=None)
    usl = us.add_parser("list")
    usl.add_argument("--tenant", required=True)
    usp2 = us.add_parser("password", help="set a password (read from stdin, never an argument)")
    usp2.add_argument("--tenant", required=True)
    usp2.add_argument("--email", required=True)
    ust = us.add_parser("totp", help="enroll a new TOTP secret (shown once) or remove it")
    ust.add_argument("--tenant", required=True)
    ust.add_argument("--email", required=True)
    ust.add_argument("--remove", action="store_true")

    sc = s.add_parser("context", help="show or set role, criticality, maintenance, admin nets")
    sc.add_argument("--tenant", required=True)
    sc.add_argument("--name", required=True)
    sc.add_argument("--role", default=None)
    sc.add_argument("--criticality", default=None)
    sc.add_argument("--maintenance", action="append", default=None, help="'sun 02:00-04:00'")
    sc.add_argument("--admin-net", action="append", default=None, help="CIDR, repeatable")
    sc.add_argument("--clear", action="append", default=[],
                    choices=["role", "maintenance", "admin-net"])  # fmt: skip

    en = sub.add_parser("enrich").add_subparsers(dest="cmd", required=True)
    en.add_parser("status", help="loaded databases, sources, licenses and warnings")
    enl = en.add_parser("lookup", help="what the offline data says about an address")
    enl.add_argument("--ip", required=True)
    eni = en.add_parser("import", help="install downloaded files (no network access)")
    eni.add_argument("--country", type=Path, help="DB-IP country lite CSV(.gz)")
    eni.add_argument("--asn", type=Path, help="DB-IP ASN lite CSV(.gz)")
    eni.add_argument("--list", action="append", default=[], metavar="NAME=PATH")
    eni.add_argument("--source", required=True, help="where the files came from")
    eni.add_argument("--license", required=True)
    eni.add_argument("--url", default="")

    args = parser.parse_args(list(argv))

    if args.area == "enrich":
        return _enrich(args, settings)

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

    if args.area == "tenant" and args.cmd == "protected":
        names = set_protected_accounts(
            session, tenant.id, add=args.add, remove=args.remove, actor=CLI_ACTOR
        )
        return f"{tenant.slug}: protected accounts: {', '.join(names)}"

    if args.area == "tenant" and args.cmd == "response":
        return _response_command(session, tenant, args)

    if args.area == "tenant" and args.cmd == "executor-key":
        ekey = ensure_executor_key(session, get_secretbox(settings), tenant.id, actor=CLI_ACTOR,
                                   rotate=args.rotate)  # fmt: skip
        return "\n".join([
            f"{tenant.slug}: executor key {ekey.fingerprint} (created {ekey.created_at})",
            ekey.public_key,
            "install on a server (as root, from server-kit/):",
            f"  sh install-response.sh --public-key \"{ekey.public_key}\" --allow <bastion ip>/32",
        ])  # fmt: skip

    if args.area == "server" and args.cmd == "ssh":
        server = ServerRepository(session, tenant.id).get_by_name(args.name)
        if server is None:
            raise CliError(f"no server named {args.name!r} in tenant {tenant.slug!r}")
        try:
            ssh_cfg = configure_server_ssh(session, server, actor=CLI_ACTOR, host=args.host,
                                           port=args.port, host_key=args.host_key)  # fmt: skip
        except SshConfigError as exc:
            raise CliError(str(exc)) from None
        return (f"{server.name}: ssh {ssh_cfg['host'] or '(no address)'}:{ssh_cfg['port']}, "
                f"host key {ssh_cfg['host_key'] or '(not pinned: no actions)'}")  # fmt: skip

    if args.area == "actions":
        incident_id = uuid.UUID(args.incident) if args.incident else None
        return "\n".join(_run_line(r) for r in list_runs(session, tenant.id, incident_id)) or (
            "no actions"
        )

    if args.area == "proposals":
        return _proposals_command(session, settings, tenant, args, transport)

    if args.area == "user":
        try:
            if args.cmd == "add":
                u = add_user(session, tenant.id, args.email, role=args.role, actor=CLI_ACTOR,
                             display_name=args.name)  # fmt: skip
            elif args.cmd == "set":
                active = None if args.active is None else args.active == "yes"
                u = update_user(session, tenant.id, args.email, actor=CLI_ACTOR, role=args.role,
                                active=active)  # fmt: skip
            elif args.cmd == "password":
                when = datetime.now(UTC)
                u = set_password(session, tenant.id, args.email, read_secret(), actor=CLI_ACTOR,
                                 now=when)  # fmt: skip
                return f"{u.email}: password set; existing sessions ended"
            elif args.cmd == "totp":
                when = datetime.now(UTC)
                if args.remove:
                    u = remove_totp(session, tenant.id, args.email, actor=CLI_ACTOR, now=when)
                    return f"{u.email}: TOTP removed (login is refused while TOTP is required)"
                u, secret, uri = enroll_totp(session, get_secretbox(settings), tenant.id,
                                             args.email, actor=CLI_ACTOR, now=when)  # fmt: skip
                return (f"{u.email}: add this to the authenticator app (shown once):\n"
                        f"  secret: {secret}\n  uri:    {uri}")  # fmt: skip
            else:
                return "email\trole\tactive\n" + "\n".join(
                    f"{x.email}\t{x.role.value}\t{x.is_active}"
                    for x in list_users(session, tenant.id)
                )
        except (UserError, PasswordPolicyError) as exc:
            raise CliError(str(exc)) from None
        return f"{u.email}\t{u.role.value}\tactive={u.is_active}\t{u.id}"

    if args.area == "server" and args.cmd == "context":
        server_id = _server_id(session, tenant, args.name)
        changes: dict[str, object] = {}
        if args.role is not None:
            changes["role"] = args.role
        if args.criticality is not None:
            changes["criticality"] = args.criticality
        if args.maintenance is not None:
            changes["maintenance_windows"] = args.maintenance
        if args.admin_net is not None:
            changes["admin_networks"] = args.admin_net
        for field_name in args.clear:
            key = {"role": "role", "maintenance": "maintenance_windows",
                   "admin-net": "admin_networks"}[field_name]  # fmt: skip
            changes[key] = None if key == "role" else []
        ctx = set_server_context(session, tenant.id, server_id, changes, actor=CLI_ACTOR)
        return f"{args.name}: " + json.dumps(ctx.as_dict(datetime.now(UTC)), sort_keys=True)

    if args.area == "server" and args.cmd == "add":
        server = add_server(
            session,
            tenant.id,
            name=args.name,
            actor=CLI_ACTOR,
            silence_threshold_s=args.silence_threshold,
        )
        return f"added server {server.name} ({server.id}); next: server enroll"

    if args.area == "server" and args.cmd == "enroll":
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

    if args.area == "server" and args.cmd == "list":
        from app.models import Server

        rows = []
        for x in ServerRepository(session, tenant.id).list(order_by=[Server.name]):
            valid = f"{x.cert_not_after:%Y-%m-%d}" if x.cert_not_after else "-"
            rows.append(f"{x.name}\t{x.status.value}\t{x.reported_hostname or '-'}\t{valid}")
        return "name\tstatus\thostname\tcert valid until\n" + "\n".join(rows)

    if args.area == "server" and args.cmd == "health":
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

    if args.area == "rules" and args.cmd == "list":
        configs = load_rule_configs(session, tenant.id)
        lines = ["id\tname\tenabled\tseverity\tconfig"]
        for rule in ALL_RULES:
            cfg = configs[rule.id]
            extra = cfg.model_dump(mode="json", exclude={"enabled", "severity"})
            sev = (cfg.severity or rule.default_severity).value
            lines.append(f"{rule.id}\t{rule.name}\t{cfg.enabled}\t{sev}\t{json.dumps(extra)}")
        return "\n".join(lines)

    if args.area == "rules" and args.cmd == "set":
        chosen = next((r for r in ALL_RULES if r.id == args.rule), None)
        if chosen is None:
            raise CliError(f"no rule {args.rule!r}")
        try:
            override = json.loads(args.config)
            validate_override(chosen, override)
        except (ValueError, TypeError) as exc:  # ValidationError is a ValueError
            raise CliError(f"invalid config for {chosen.id}: {exc}") from exc
        repo = SettingRepository(session, tenant.id)
        stored = repo.get_value(RULES_SETTING, {})
        overrides = dict(stored) if isinstance(stored, dict) else {}
        previous = overrides.get(chosen.id)
        overrides[chosen.id] = override
        repo.set_value(RULES_SETTING, overrides)
        record(
            session,
            tenant.id,
            actor=CLI_ACTOR,
            event_type=EventType.SETTINGS_CHANGED,
            target=f"tenant:{tenant.id}",
            payload={"key": f"{RULES_SETTING}.{chosen.id}", "old": previous, "new": override},
        )
        return f"{tenant.slug}: {chosen.id} override set to {json.dumps(override)}"

    if args.area == "alerts" and args.cmd == "list":
        lines = ["created (UTC)\tid\trule\tseverity\tstatus\tevents\ttitle"]
        for a in recent_alerts(session, tenant.id, limit=max(1, min(args.limit, 500))):
            lines.append(
                f"{a.created_at:%Y-%m-%d %H:%M:%S}\t{a.id}\t{a.rule_id}\t{a.severity.value}\t"
                f"{a.status.value}\t{a.event_count}\t{_printable(a.title, 120)}"
            )
        return "\n".join(lines)

    if args.area == "ingest" and args.cmd == "events":
        lines = ["time (UTC)\tserver\ttype\toutcome\tactor\tsource ip\ttarget"]
        for e, name in recent_events(session, tenant.id, limit=max(1, min(args.limit, 500))):
            target = e.target_user or e.target_package or e.target_unit or e.target_file or "-"
            lines.append(
                f"{e.time:%Y-%m-%d %H:%M:%S}\t{name}\t{e.type}\t{e.outcome}\t"
                f"{_printable(e.actor_user or '-')}\t{e.src_ip or '-'}\t{_printable(target)}"
            )
        return "\n".join(lines)

    if args.area == "incidents" and args.cmd == "list":
        lines = ["last seen (UTC)\tid\tseverity\tstatus\talerts\tstages\ttitle"]
        for i in recent_incidents(session, tenant.id, limit=max(1, min(args.limit, 500))):
            lines.append(
                f"{i.last_seen:%Y-%m-%d %H:%M:%S}\t{i.id}\t{i.severity.value}\t"
                f"{i.status.value}\t{i.alert_count}\t{','.join(i.stages)}\t"
                f"{_printable(i.title, 120)}"
            )
        return "\n".join(lines)

    if args.area == "incidents" and args.cmd == "show":
        incident, alerts = incident_with_alerts(session, tenant.id, uuid.UUID(args.id))
        lines = [
            f"{incident.id}\t{incident.severity.value} (from {incident.base_severity.value})\t"
            f"{incident.status.value}\t{_printable(incident.title, 160)}",
            f"stages: {' -> '.join(incident.stages)}",
            "users: " + _printable(", ".join(incident.entities.get("users", [])) or "-", 200),
            "source ips: " + (", ".join(incident.entities.get("src_ips", [])) or "-"),
            "flags: " + (", ".join((incident.enrichment or {}).get("flags", [])) or "-"),
            *_ip_lines(incident.enrichment or {}),
            *_triage_lines(incident.triage),
            *_proposal_lines(list_proposals(session, tenant.id, incident_id=incident.id)),
            "alerts:",
        ]
        for a in alerts:
            lines.append(
                f"  {a.first_seen:%Y-%m-%d %H:%M:%S}\t{a.id}\t{a.rule_id}\t{a.severity.value}\t"
                f"{_printable(a.title, 120)}"
            )
        return "\n".join(lines)

    if args.area == "incidents" and args.cmd == "status":
        incident = change_status(
            session,
            tenant.id,
            uuid.UUID(args.id),
            IncidentStatus(args.to),
            actor=CLI_ACTOR,
            note=args.note,
        )
        return f"incident {incident.id} is now {incident.status.value}"

    if args.area == "server" and args.cmd == "revoke":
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


def _triage_lines(triage: dict[str, Any] | None) -> list[str]:
    """The stored TriageResult as plain terminal lines (text from logs stays printable-only)."""
    if not triage:
        return ["assessment: pending"]
    out = [
        f"assessment ({triage.get('triager')}): {triage.get('severity')}",
        "  " + _printable(str(triage.get("summary", "")), 600),
    ]
    out += ["  - " + _printable(str(d), 300) for d in triage.get("details", [])]
    out += ["  next: " + _printable(str(s), 300) for s in triage.get("next_steps", [])]
    return out


def _response_command(session: Session, tenant: Tenant, args: argparse.Namespace) -> str:
    changes: dict[str, Any] = {}
    if args.enabled is not None:
        changes["enabled"] = args.enabled
    if args.dry_run is not None:
        changes["dry_run"] = args.dry_run == "on"
    for key in ("protected_networks", "soc_networks"):
        raw = getattr(args, key)
        if raw is not None:
            changes[key] = [n.strip() for n in raw.split(",") if n.strip()]
    for key in ("proposal_ttl_minutes", "execute_within_minutes"):
        if getattr(args, key) is not None:
            changes[key] = getattr(args, key)
    if args.second_approval is not None:
        changes["second_approval"] = args.second_approval == "on"
    names = ("per_hour", "per_server_per_hour", "isolate_per_hour")
    limits = {k: getattr(args, k) for k in names if getattr(args, k) is not None}
    if limits:
        changes["rate_limits"] = limits
    try:
        if changes:
            cfg = set_response_settings(session, tenant.id, changes, actor=CLI_ACTOR)
        else:
            cfg = response_settings(session, tenant.id)
    except ValueError as exc:
        raise CliError(str(exc)) from None
    state = "on" if cfg.enabled else "off"
    if cfg.enabled and cfg.dry_run:
        state += " (dry-run: approved actions are logged, not run)"
    lim = cfg.rate_limits
    return "\n".join(
        [
            f"{tenant.slug}: response {state}",
            f"  protected networks: {', '.join(map(str, cfg.protected_networks)) or 'none'}",
            f"  SOC networks: {', '.join(map(str, cfg.soc_networks)) or 'none'}",
            f"  rate limits: {lim.per_hour}/h per tenant, {lim.per_server_per_hour}/h per server, "
            f"{lim.isolate_per_hour}/h isolations",
            f"  approvals: proposals expire after {cfg.proposal_ttl_minutes} min, approved actions "
            f"after {cfg.execute_within_minutes} min; second admin for high-risk: "
            f"{'on' if cfg.second_approval else 'off'}",
        ]
    )


def _proposal_line(p: ActionProposal) -> str:
    params = " ".join(f"{k}={_printable(str(v), 80)}" for k, v in p.params.items())
    decision = _printable(str((p.decision or {}).get("reason", "?")), 160)
    flags = "".join((" [confirm]" if p.needs_confirmation else "",
                     " [2 admins]" if p.needs_second else ""))  # fmt: skip
    return (f"{p.id}\t{p.status.value}\t{p.action} {params}\tserver {p.server_id}\t"
            f"until {p.expires_at:%Y-%m-%d %H:%M}\t{decision}{flags}")  # fmt: skip


def _proposal_lines(proposals: list[ActionProposal]) -> list[str]:
    """Proposed actions with their state and policy decision (nothing runs from here)."""
    if not proposals:
        return []
    return ["proposed actions (decide with 'proposals approve|reject --id ID --as EMAIL'):",
            *(f"  {_proposal_line(p)}" for p in proposals)]  # fmt: skip


def _run_line(run: ActionRun) -> str:
    params = " ".join(f"{k}={_printable(str(v), 80)}" for k, v in run.params.items())
    extra = f" ({_printable(run.error, 200)})" if run.error else ""
    undo = f" undo of {run.undo_of}" if run.undo_of else ""
    return (f"{run.id}\t{run.status.value}\t{run.action} {params}\tserver {run.server_id}\t"
            f"attempts {run.attempts}{undo}{extra}")  # fmt: skip


def _tenant_run(session: Session, tenant: Tenant, run_id: uuid.UUID) -> ActionRun | None:
    return session.scalars(
        select(ActionRun).where(ActionRun.id == run_id, ActionRun.tenant_id == tenant.id),
        execution_options={TENANT_OPTION: tenant.id},
    ).one_or_none()


def _proposals_command(session: Session, settings: Settings, tenant: Tenant,
                       args: argparse.Namespace, transport: Transport | None) -> str:  # fmt: skip
    if args.cmd == "list":
        incident_id = uuid.UUID(args.incident) if args.incident else None
        rows = list_proposals(session, tenant.id, incident_id=incident_id,
                              statuses=OPEN_PROPOSALS if args.open else None)  # fmt: skip
        return "\n".join(_proposal_line(p) for p in rows) or "no proposals"
    try:
        user = get_user(session, tenant.id, args.as_user)
    except UserError as exc:
        raise CliError(str(exc)) from None
    pid = uuid.UUID(args.id)
    executor = Executor(session, get_secretbox(settings), transport or OpenSshTransport())
    try:
        if args.cmd == "approve":
            p = approvals.approve(session, tenant.id, pid, user_id=user.id,
                                  confirmed=args.confirm, note=args.note)  # fmt: skip
            if args.execute and p.status == ProposalStatus.APPROVED:
                p = approvals.execute(session, tenant.id, pid, user_id=user.id, executor=executor)
        elif args.cmd == "reject":
            p = approvals.reject(session, tenant.id, pid, user_id=user.id, note=args.note)
        elif args.cmd == "execute":
            p = approvals.execute(session, tenant.id, pid, user_id=user.id, executor=executor)
        else:
            p = approvals.undo(session, tenant.id, pid, user_id=user.id, executor=executor,
                               confirmed=args.confirm)  # fmt: skip
    except ApprovalError as exc:
        session.commit()  # keep what happened before the refusal (expiry, audit entries)
        raise CliError(str(exc)) from None
    lines = [_proposal_line(p)]
    for run_id in (p.run_id, p.undo_run_id):
        run = _tenant_run(session, tenant, run_id) if run_id else None
        if run is not None and run.status != RunStatus.APPROVED:
            lines.append(f"  run {_run_line(run)}")
            if run.result:
                lines.append(
                    f"  server said: {_printable(str(run.result.get('message', '')), 200)}"
                )
    return "\n".join(lines)


def _ip_lines(enrichment: dict[str, Any]) -> list[str]:
    """One line per source address: country, ASN and list hits (offline data)."""
    out = []
    for ip, info in sorted((enrichment.get("ips") or {}).items())[:20]:
        if info.get("private"):
            desc = "local address"
        else:
            parts = [info.get("country") or "no geo data"]
            if info.get("asn"):
                parts.append(f"AS{info['asn']} {_printable(info.get('as_org') or '', 40)}")
            parts += info.get("lists") or []
            desc = ", ".join(parts)
        out.append(f"  {ip}: {desc}")
    return out


def _enrich(args: argparse.Namespace, settings: Settings) -> str:
    data_dir = Path(settings.enrich_data_dir)
    if args.cmd == "status":
        return json.dumps(EnrichmentDB.load(data_dir).status(), indent=1, sort_keys=True)
    if args.cmd == "lookup":
        info = EnrichmentDB.load(data_dir).lookup(args.ip)
        if info is None:
            raise CliError("not an IP address")
        return json.dumps({"ip": info.ip, **info.as_dict()}, sort_keys=True)
    plan = ImportPlan()
    if args.country:
        plan.country = Source(args.country, args.source, args.license, args.url)
    if args.asn:
        plan.asn = Source(args.asn, args.source, args.license, args.url)
    for item in args.list:
        name, sep, path = item.partition("=")
        if not sep:
            raise CliError(f"--list expects NAME=PATH, got {item!r}")
        plan.lists[name.strip().lower()] = Source(Path(path), args.source, args.license, args.url)
    if not (plan.country or plan.asn or plan.lists):
        raise CliError("nothing to import: give --country, --asn or --list")
    manifest = run_import(data_dir, plan)
    return json.dumps(manifest["counts"], sort_keys=True) + (
        "\nwarnings:\n  " + "\n  ".join(manifest["warnings"]) if manifest["warnings"] else ""
    )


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
        except (CliError, ConfigError, LookupError, ServerStateError, ValueError, OSError) as exc:
            session.rollback()
            print(f"error: {exc}", file=sys.stderr)
            return 1
    engine.dispose()
    print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
