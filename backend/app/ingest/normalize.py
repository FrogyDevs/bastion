"""Normalization: raw events -> the one event schema detection rules read (WP-08).

Runs in the worker. Each run takes a batch of raw events that are not yet
normalized and have settled (older than a few seconds, so multi-line records
have arrived), maps them, upserts into `events` and marks the raw rows done.

- Mappers are plain functions per parser. Every parsed action is either mapped
  or listed in `IGNORED_ACTIONS`; tests hold every fixture line to that.
- `event_key` is stable (server + source + raw dedup key, or the auditd record
  id), so re-running normalization updates the same rows instead of adding new
  ones.
- auditd records with the same serial (SYSCALL + EXECVE + PATH + ...) become one
  event. A record that arrives late re-builds and updates that event.
- Values are untrusted log content. They are length-capped and type-checked
  before they reach typed columns (an IP column only gets a valid IP); anything
  that doesn't fit stays in `details`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import uuid
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.enrich import store as enrich_store
from app.models import Event, ParseStatus, RawEvent, Server

log = logging.getLogger("app.normalize")

SCHEMA_VERSION = 1
SETTLE_S = 5.0
MAX_FUTURE_SKEW = timedelta(minutes=5)
AUDIT_GROUP_WINDOW = timedelta(minutes=5)
AUDIT_UNSET = 4294967295  # auid of processes with no login session

_COLUMN_CAPS = {
    "actor_user": 64,
    "actor_process": 256,
    "target_user": 64,
    "target_group": 64,
    "target_file": 1024,
    "target_unit": 256,
    "target_package": 256,
    "command": 8192,
}
_INT_COLUMNS = {
    "actor_uid": (0, 2**32),
    "target_uid": (0, 2**32),
    "src_port": (0, 65535),
    "dst_port": (0, 65535),
}
_IP_COLUMNS = ("src_ip", "dst_ip")


@dataclass
class Draft:
    """One normalized event before identity, time and key are added."""

    source: str
    category: str
    type: str
    outcome: str = "unknown"
    columns: dict[str, Any] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)
    key_suffix: str = ""


def _pick(fields: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: fields[k] for k in keys if fields.get(k) is not None}


# --- mappers ---------------------------------------------------------------------------------
def _sshd(action: str, f: dict[str, Any]) -> list[Draft]:
    cols = _pick(f, "src_ip", "src_port") | {"actor_user": f.get("user")}
    types = {
        "login_success": ("ssh_login", "success"),
        "login_failed": ("ssh_login", "failure"),
        "invalid_user": ("ssh_invalid_user", "failure"),
        "max_auth_exceeded": ("ssh_max_auth_exceeded", "failure"),
    }
    if action not in types:
        return []
    kind, outcome = types[action]
    details = _pick(f, "method", "key_type", "key_fingerprint", "invalid_user")
    return [Draft("sshd", "authentication", kind, outcome, cols, details)]


def _pam(action: str, f: dict[str, Any]) -> list[Draft]:
    details = _pick(f, "pam_module", "pam_service", "pam_type", "ruser", "tty")
    if action == "auth_failure":
        cols = {"actor_user": f.get("user"), "actor_uid": f.get("uid"), "src_ip": f.get("rhost")}
        if f.get("rhost"):
            details["rhost"] = f["rhost"]
        return [Draft("pam", "authentication", "pam_auth_failure", "failure", cols, details)]
    if action in ("session_opened", "session_closed"):
        cols = {
            "target_user": f.get("user"),
            "target_uid": f.get("uid"),
            "actor_user": f.get("by_user"),
            "actor_uid": f.get("by_uid"),
        }
        return [Draft("pam", "session", action, "success", cols, details)]
    if action == "password_changed":
        cols = {"target_user": f.get("user")}
        return [Draft("pam", "account", "password_changed", "success", cols, details)]
    if action in (
        "user_unknown",
        "no_password_given",
        "conversation_failed",
        "password_check_failed",
    ):
        cols = {"actor_user": f.get("user")}
        return [Draft("pam", "authentication", f"pam_{action}", "failure", cols, details)]
    return []


def _sudo(action: str, f: dict[str, Any]) -> list[Draft]:
    cols = {
        "actor_user": f.get("user"),
        "target_user": f.get("run_as"),
        "command": f.get("command"),
    }
    details = _pick(f, "tty", "cwd", "reason", "attempts")
    outcome = "success" if action == "command" else "failure"
    return [Draft("sudo", "privilege", f"sudo_{action}", outcome, cols, details)]


def _su(action: str, f: dict[str, Any]) -> list[Draft]:
    cols = {"actor_user": f.get("user"), "target_user": f.get("target")}
    outcome = "success" if action == "su_success" else "failure"
    return [Draft("su", "privilege", "su", outcome, cols, _pick(f, "tty"))]


_ACCOUNT_TYPES = {
    "user_created",
    "user_deleted",
    "user_locked",
    "user_unlocked",
    "user_renamed",
    "user_changed",
    "password_changed",
    "password_expiry_changed",
    "user_create_failed",
    "group_created",
    "group_deleted",
    "group_member_added",
    "group_member_removed",
}


def _accounts(action: str, f: dict[str, Any]) -> list[Draft]:
    if action not in _ACCOUNT_TYPES:
        return []
    cols: dict[str, Any] = {
        "target_user": f.get("user"),
        "target_uid": f.get("uid"),
        "target_group": f.get("group"),
        "actor_user": f.get("by_user"),
    }
    details = _pick(
        f,
        "gid",
        "home",
        "shell",
        "new_name",
        "attribute",
        "old_value",
        "new_value",
        "shadow",
        "owner",
    )
    if action == "user_changed" and str(f.get("attribute", "")).upper() == "UID":
        cols["target_uid"] = _int_or_none(f.get("new_value"))
    outcome = "failure" if action == "user_create_failed" else "success"
    return [Draft("accounts", "account", action, outcome, cols, details)]


def _cron(action: str, f: dict[str, Any]) -> list[Draft]:
    if action == "job_run":
        cols = {"actor_user": f.get("user"), "command": f.get("command")}
        return [Draft("cron", "process", "cron_job_run", "success", cols)]
    if action == "crontab_reload":
        cols = {"target_user": f.get("user"), "target_file": f.get("file")}
        return [Draft("cron", "persistence", "crontab_reloaded", "success", cols)]
    if action.startswith("crontab_") and action != "crontab_list":
        cols = {"actor_user": f.get("by_user"), "target_user": f.get("user")}
        return [Draft("cron", "persistence", action, "success", cols)]
    return []


def _systemd(action: str, f: dict[str, Any]) -> list[Draft]:
    if action in ("unit_started", "unit_stopped", "unit_reloaded", "unit_failed"):
        outcome = "failure" if action == "unit_failed" else "success"
        cols = {"target_unit": f.get("unit")}
        return [
            Draft("systemd", "service", action, outcome, cols, _pick(f, "description", "detail"))
        ]
    if action == "unit_file_warning":
        cols = {"target_file": f.get("file")}
        return [Draft("systemd", "service", action, "unknown", cols, _pick(f, "problem"))]
    if action == "daemon_reload_requested":
        details = _pick(f, "pid", "client")
        return [Draft("systemd", "service", "systemd_reload_requested", "success", {}, details)]
    return []


_PACKAGE_OPS = {"install", "upgrade", "remove", "purge", "reinstall", "downgrade"}


def _apt(action: str, f: dict[str, Any]) -> list[Draft]:
    op = action.removeprefix("package_")
    if op not in _PACKAGE_OPS:
        return []
    drafts = []
    for spec in f.get("packages") or []:
        name, _, version = str(spec).partition(" ")
        drafts.append(
            Draft(
                "apt",
                "package",
                action,
                "success",
                {"target_package": name},
                {"version": version} if version else {},
                key_suffix=name,
            )
        )
    return drafts


def _dpkg(action: str, f: dict[str, Any]) -> list[Draft]:
    op = action.removeprefix("dpkg_")
    if op not in _PACKAGE_OPS:
        return []
    details = _pick(f, "old_version", "new_version")
    cols = {"target_package": f.get("package")}
    return [Draft("dpkg", "package", f"package_{op}", "success", cols, details)]


_BLOCK_VERDICTS = {"BLOCK", "DROP", "REJECT", "DENY", "DENIED"}


def _firewall(action: str, f: dict[str, Any]) -> list[Draft]:
    if action != "packet_logged":
        return []
    verdict = str(f.get("verdict") or "").upper()
    outcome = "blocked" if verdict in _BLOCK_VERDICTS else ("allowed" if verdict else "unknown")
    cols = _pick(f, "src_ip", "dst_ip", "src_port", "dst_port")
    details = _pick(f, "source", "verdict", "proto", "in_iface", "out_iface", "tcp_flags")
    return [Draft("firewall", "network", "firewall_packet", outcome, cols, details)]


def _kernel(action: str, f: dict[str, Any]) -> list[Draft]:
    if action == "apparmor_denied":
        cols = {"actor_process": f.get("comm"), "target_file": f.get("name")}
        details = _pick(f, "profile", "operation", "requested", "pid")
        return [Draft("apparmor", "process", "apparmor_denied", "blocked", cols, details)]
    return []


def _rsyslogd(action: str, f: dict[str, Any]) -> list[Draft]:
    kinds = {"daemon_start": "logging_started", "daemon_stop": "logging_stopped"}
    if action not in kinds:
        return []
    return [Draft("rsyslogd", "logging", kinds[action], "success")]


def _heartbeat(action: str, f: dict[str, Any]) -> list[Draft]:
    # Plain "alive" heartbeats and canaries are not events: the worker's stream check
    # (app.ingest.streams) reads them from raw events. One that reports lines journald
    # dropped before forwarding is an event.
    missed = f.get("syslog_missed")
    if action != "lines_lost" or not isinstance(missed, int) or missed <= 0:
        return []
    details = {"missed": missed, "window_min": f.get("window_min")}
    return [Draft("heartbeat", "logging", "log_lines_lost", "failure", {}, details)]


def _forgery(action: str, f: dict[str, Any]) -> list[Draft]:
    # A line under a root-only program name from a non-root sender (app.ingest.trust).
    if action != "root_program_forged":
        return []
    cols = {"actor_uid": f.get("uid"), "actor_process": f.get("program")}
    details = _pick(f, "program", "claimed")
    return [Draft("ingest", "logging", "log_forged", "failure", cols, details)]


Mapper = Callable[[str, dict[str, Any]], list[Draft]]
MAPPERS: dict[str, Mapper] = {
    "sshd": _sshd,
    "pam": _pam,
    "sudo": _sudo,
    "su": _su,
    "accounts": _accounts,
    "cron": _cron,
    "systemd": _systemd,
    "apt": _apt,
    "dpkg": _dpkg,
    "firewall": _firewall,
    "kernel": _kernel,
    "rsyslogd": _rsyslogd,
    "heartbeat": _heartbeat,
    "forgery": _forgery,
}

# (parser, action) pairs deliberately not turned into events: noise for the v1
# rules, or covered by another line (dpkg status lines repeat apt/dpkg ops).
# auditd records are handled as groups (see `_audit_group`).
IGNORED_ACTIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("sshd", "connection_closed"),
        ("sshd", "disconnected"),
        ("sshd", "disconnect_received"),
        ("sshd", "bad_client_banner"),
        ("sshd", "server_listening"),
        ("sshd", "server_stopping"),
        ("pam", "pam_message"),
        ("accounts", "group_file_updated"),
        ("cron", "crontab_list"),
        ("cron", "daemon_message"),
        ("systemd", "slice_created"),
        ("systemd", "slice_removed"),
        ("systemd", "unit_starting"),
        ("systemd", "unit_stopping"),
        ("systemd", "unit_reloading"),
        ("systemd", "unit_finished"),
        ("systemd", "unit_deactivated"),
        ("systemd", "unit_process_exited"),
        ("systemd", "unit_message"),
        ("systemd", "daemon_reload"),
        ("systemd", "daemon_reload_finished"),
        ("apt", "transaction_start"),
        ("apt", "transaction_end"),
        ("apt", "command_line"),
        ("apt", "requested_by"),  # attached to the package events of its transaction
        ("apt", "error"),
        ("dpkg", "dpkg_status"),
        ("dpkg", "dpkg_configure"),
        ("dpkg", "dpkg_trigproc"),
        ("dpkg", "dpkg_startup"),
        ("dpkg", "dpkg_conffile"),
        ("kernel", "apparmor_status"),
        ("kernel", "apparmor_audit"),
        ("kernel", "audit_record"),
        ("heartbeat", "heartbeat"),
        ("heartbeat", "canary"),
        ("rsyslogd", "daemon_message"),
    }
)
AUDITD = "auditd"


# --- auditd groups ---------------------------------------------------------------------------
def _audit_ref(raw: RawEvent) -> tuple[str, str] | None:
    f = raw.fields
    serial, stamp = f.get("audit_serial"), f.get("audit_time")
    if isinstance(serial, str) and isinstance(stamp, str):
        return stamp, serial
    return None


def _audit_group(records: Sequence[RawEvent]) -> list[Draft]:
    """One event from the records of one auditd event (same time:serial)."""
    by_type: dict[str, list[dict[str, Any]]] = {}
    for r in sorted(records, key=lambda r: r.id):
        by_type.setdefault(str(r.fields.get("record_type")), []).append(r.fields)
    syscalls = by_type.get("SYSCALL")
    if not syscalls:
        # USER_*/CRED_* records repeat what PAM already logs; other types are noise for v1.
        return []
    sc = syscalls[0]
    auid = _int_or_none(sc.get("auid"))
    actor_user = sc.get("AUID") if auid is not None and auid != AUDIT_UNSET else None
    cols: dict[str, Any] = {
        "actor_user": actor_user,
        "actor_uid": auid if auid != AUDIT_UNSET else None,
        "actor_process": sc.get("exe"),
    }
    details = _pick(
        sc,
        "syscall",
        "SYSCALL",
        "uid",
        "UID",
        "euid",
        "EUID",
        "tty",
        "ses",
        "comm",
        "pid",
        "ppid",
        "exit",
    )
    details["audit_key"] = sc.get("key")
    for rec in by_type.get("CWD", []):
        details["cwd"] = rec.get("cwd")
    for rec in by_type.get("PROCTITLE", []):
        details["proctitle"] = rec.get("proctitle")
    paths = [p for p in by_type.get("PATH", []) if p.get("name")]
    if paths:
        target = next((p for p in reversed(paths) if p.get("nametype") != "PARENT"), paths[-1])
        cols["target_file"] = target.get("name")
        details["paths"] = [p.get("name") for p in paths][:16]
    outcome = {"yes": "success", "no": "failure"}.get(str(sc.get("success")), "unknown")
    execve = by_type.get("EXECVE")
    if execve or sc.get("SYSCALL") == "execve" or str(sc.get("syscall")) == "59":
        if execve:
            args = [str(a) for a in execve[0].get("args") or []]
            cols["command"] = " ".join(args)
        return [Draft(AUDITD, "process", "process_exec", outcome, cols, details)]
    if paths:
        return [Draft(AUDITD, "file", "file_access", outcome, cols, details)]
    return [Draft(AUDITD, "process", "syscall", outcome, cols, details)]


def _load_audit_group(session: Session, raw: RawEvent, ref: tuple[str, str]) -> list[RawEvent]:
    stamp, serial = ref
    return list(
        session.scalars(
            select(RawEvent).where(
                RawEvent.server_id == raw.server_id,
                RawEvent.parser == AUDITD,
                RawEvent.fields["audit_serial"].astext == serial,
                RawEvent.fields["audit_time"].astext == stamp,
                RawEvent.received_at.between(
                    raw.received_at - AUDIT_GROUP_WINDOW, raw.received_at + AUDIT_GROUP_WINDOW
                ),
            ),
            execution_options={TENANT_OPTION: raw.tenant_id},
        )
    )


def _apt_requested_by(session: Session, raw: RawEvent) -> dict[str, Any]:
    """Requested-By / Commandline of the apt transaction this package line belongs to."""
    rows = session.scalars(
        select(RawEvent)
        .where(
            RawEvent.server_id == raw.server_id,
            RawEvent.parser == "apt",
            RawEvent.id < raw.id,
            RawEvent.received_at >= raw.received_at - timedelta(hours=1),
        )
        .order_by(RawEvent.id.desc())
        .limit(8),
        execution_options={TENANT_OPTION: raw.tenant_id},
    )
    out: dict[str, Any] = {}
    for r in rows:
        if r.action == "requested_by":
            out.setdefault("actor_user", r.fields.get("user"))
            out.setdefault("actor_uid", r.fields.get("uid"))
        elif r.action == "command_line":
            out.setdefault("command", r.fields.get("value"))
        elif r.action == "transaction_start":
            break
    return out


# --- cleaning and rows -----------------------------------------------------------------------
def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit() and len(value) <= 12:
        return int(value)
    return None


def _ip_or_none(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        return str(ipaddress.ip_address(value.strip("[]")))
    except ValueError:
        return None


def clean_columns(columns: dict[str, Any], details: dict[str, Any]) -> dict[str, Any]:
    """Type-check and cap typed columns. A value that doesn't fit moves to details."""
    out: dict[str, Any] = {}
    for key, value in columns.items():
        if value is None or value == "":
            continue
        if key in _IP_COLUMNS:
            ip = _ip_or_none(value)
            if ip is None:
                details.setdefault(f"{key}_raw", str(value)[:256])
            out[key] = ip
        elif key in _INT_COLUMNS:
            n = _int_or_none(value)
            lo, hi = _INT_COLUMNS[key]
            out[key] = n if n is not None and lo <= n <= hi else None
        elif key in _COLUMN_CAPS:
            out[key] = str(value)[: _COLUMN_CAPS[key]]
        else:
            raise KeyError(f"unknown event column {key!r}")
    return out


def event_key(server_id: uuid.UUID, source: str, ref: str) -> str:
    return hashlib.sha256(f"{server_id}|{source}|{ref}".encode()).hexdigest()


def event_time(reported: datetime | None, received: datetime) -> tuple[datetime, bool]:
    """Time from the log line unless it is implausibly in the future (clock or forgery)."""
    if reported is None or reported > received + MAX_FUTURE_SKEW:
        return received, reported is not None
    return reported, False


def _row(draft: Draft, raws: Sequence[RawEvent], key: str) -> dict[str, Any]:
    first = min(raws, key=lambda r: r.id)
    times = [r.event_time for r in raws if r.event_time is not None]
    reported = min(times) if times else None
    when, clamped = event_time(reported, first.received_at)
    details = {k: v for k, v in draft.details.items() if v is not None}
    if clamped and reported is not None:
        details["reported_time"] = reported.isoformat()
    columns = clean_columns(draft.columns, details)
    return {
        "tenant_id": first.tenant_id,
        "server_id": first.server_id,
        "event_key": key,
        "schema_version": SCHEMA_VERSION,
        "time": when,
        "received_at": first.received_at,
        "source": draft.source,
        "category": draft.category,
        "type": draft.type,
        "outcome": draft.outcome,
        **{c: None for c in (*_COLUMN_CAPS, *_INT_COLUMNS, *_IP_COLUMNS)},
        "src_country": None,  # set from offline geo data in build_events (WP-15)
        "src_asn": None,
        **columns,
        "details": details,
        "raw_refs": sorted(r.id for r in raws),
    }


@dataclass
class NormalizeStats:
    raw: int = 0
    events: int = 0
    skipped: int = 0
    errors: int = 0
    by_type: Counter[str] = field(default_factory=Counter)


def build_events(
    session: Session, raws: Iterable[RawEvent]
) -> tuple[list[dict[str, Any]], NormalizeStats]:
    stats = NormalizeStats()
    rows: dict[str, dict[str, Any]] = {}
    for raw in raws:
        stats.raw += 1
        if raw.parse_status != ParseStatus.PARSED or raw.parser is None or raw.action is None:
            stats.skipped += 1
            continue
        try:
            if raw.parser == AUDITD:
                ref = _audit_ref(raw)
                if ref is None:
                    stats.skipped += 1
                    continue
                group = _load_audit_group(session, raw, ref)
                if raw not in group:
                    group.append(raw)
                key = event_key(raw.server_id, AUDITD, ":".join(ref))
                for draft in _audit_group(group):
                    rows[key] = _row(draft, group, key)
                continue
            mapper = MAPPERS.get(raw.parser)
            drafts = mapper(raw.action, dict(raw.fields)) if mapper else []
            if not drafts:
                stats.skipped += 1
                continue
            if raw.parser == "apt":
                context = _apt_requested_by(session, raw)
                for d in drafts:
                    d.columns.update(context)
            for d in drafts:
                key = event_key(raw.server_id, d.source, f"{raw.dedup_key}|{d.key_suffix}")
                rows[key] = _row(d, [raw], key)
        except Exception:
            # A mapper bug must not block the pipeline; log only ids, never content.
            stats.errors += 1
            log.exception("normalization failed", extra={"raw_id": raw.id, "parser": raw.parser})
    geo = enrich_store.current()
    for row in rows.values():
        stats.by_type[row["type"]] += 1
        if row.get("src_ip") and (info := geo.lookup(str(row["src_ip"]))) and not info.private:
            row["src_country"], row["src_asn"] = info.country, info.asn
    stats.events = len(rows)
    return list(rows.values()), stats


def upsert_events(session: Session, rows: Sequence[dict[str, Any]]) -> None:
    if not rows:
        return
    stmt = insert(Event).values(list(rows))
    keep = {"tenant_id", "server_id", "event_key", "id"}
    stmt = stmt.on_conflict_do_update(
        constraint="uq_events_tenant_id_event_key",
        set_={c.name: stmt.excluded[c.name] for c in Event.__table__.columns if c.name not in keep},
    )
    # Rows of several tenants in one statement; each carries the tenant of its raw event.
    session.execute(stmt, execution_options={UNSCOPED_OPTION: True})


def normalize_pending(
    session: Session, now: datetime, *, limit: int = 2000, settle_s: float = SETTLE_S
) -> NormalizeStats:
    """Normalize one batch of settled raw events (all tenants). Caller commits."""
    raws = list(
        session.scalars(
            select(RawEvent)
            .where(
                RawEvent.normalized.is_(False),
                RawEvent.received_at <= now - timedelta(seconds=settle_s),
            )
            .order_by(RawEvent.id)
            .limit(limit)
            .with_for_update(skip_locked=True),
            execution_options={UNSCOPED_OPTION: True},  # the job covers every tenant
        )
    )
    rows, stats = build_events(session, raws)
    upsert_events(session, rows)
    if raws:
        session.execute(
            update(RawEvent)
            .where(RawEvent.id.in_([r.id for r in raws]))
            .values(normalized=True)
            .execution_options(synchronize_session=False),
            execution_options={UNSCOPED_OPTION: True},
        )
    return stats


def recent_events(
    session: Session, tenant_id: uuid.UUID, *, limit: int = 20
) -> list[tuple[Event, str]]:
    """Newest events of one tenant with their server name (for the CLI until the UI exists)."""

    rows = session.execute(
        select(Event, Server.name)
        .join(Server, Server.id == Event.server_id)
        .order_by(Event.time.desc(), Event.id.desc())
        .limit(limit),
        execution_options={TENANT_OPTION: tenant_id},
    )
    return [(e, name) for e, name in rows]
