"""Export analyst-labeled incidents as eval scenarios (WP-23, used in the pilot WP-27).

Each incident with true/false-positive feedback becomes one scenario in the
`/eval` format (schema.py), rebuilt from the raw lines behind its alerts so it
can be replayed through the real pipeline:

- true positive  -> `verdict: malicious` with the rules that fired, the
  analyst's severity and playbook (or the incident's own);
- false positive -> `verdict: benign` with the rules that fired in `exercises`.

Customer data must not leave as it is, so every line is redacted with one
consistent mapping per scenario: addresses become documentation or private
test ranges, server names `srv-N`, account names `user-N` (system accounts such
as root stay, rules depend on them), e-mail addresses, domain names and key
fingerprints placeholders. The analyst's note is redacted the same way.
Redaction is best effort on free text: review an export before it goes into
`/eval` or leaves the company.

Every exported scenario is validated with the eval schema before it is returned.
"""

from __future__ import annotations

import ipaddress
import re
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.repositories import SettingRepository
from app.core.tenancy import TENANT_OPTION
from app.detect.engine import RULES_SETTING
from app.evalset.schema import RULE_IDS, Scenario
from app.ingest.trust import TRUST_SD_ID
from app.models import Alert, Event, Incident, RawEvent, Server
from app.respond.playbooks import PLAYBOOKS

MAX_SCENARIOS = 500
MAX_EVENTS = 2000  # normalized events per incident
MAX_LINES = 5000  # raw lines per scenario (schema allows 20000)

# Accounts that carry meaning for the rules and identify nobody.
SYSTEM_ACCOUNTS = frozenset(
    {
        "root",
        "bastion",
        "nobody",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "list",
        "irc",
        "gnats",
        "sshd",
        "syslog",
        "messagebus",
        "systemd-network",
        "systemd-resolve",
        "systemd-timesync",
        "_apt",
        "polkitd",
        "ubuntu",
        "debian",
        "admin",
        "test",
        "guest",
        "user",
        "oracle",
        "postgres",
        "mysql",
        "ftp",
        "git",
        "invalid",
    }
)

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Candidates only (also matches times like 10:00:26): _ip() keeps what isn't an address.
_IPV6 = re.compile(r"(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_FQDN = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:com|net|org|ch|de|at|fr|it|li|eu|io|co|uk|local|lan|internal|"
    r"corp|home|intra|cloud|dev|app|info|biz)\b",
    re.IGNORECASE,
)
_FINGERPRINT = re.compile(r"\b(SHA256|MD5):[A-Za-z0-9+/:=]{16,}")


@dataclass
class Redactor:
    """One consistent mapping per scenario: the same value always gets the same placeholder."""

    servers: dict[str, str] = field(default_factory=dict)
    users: dict[str, str] = field(default_factory=dict)
    ips: dict[str, str] = field(default_factory=dict)
    other: dict[str, str] = field(default_factory=dict)

    def server(self, name: str) -> str:
        if name not in self.servers:
            self.servers[name] = f"srv-{len(self.servers) + 1}"
        return self.servers[name]

    def user(self, name: str) -> str:
        if name in SYSTEM_ACCOUNTS:
            return name
        if name not in self.users:
            self.users[name] = f"user-{len(self.users) + 1}"
        return self.users[name]

    def _ip(self, raw: str) -> str:
        if raw in self.ips:
            return self.ips[raw]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return raw
        n = len(self.ips) + 1
        if ip.version == 6:
            new = "::1" if ip.is_loopback else f"2001:db8::{n:x}"
        elif ip.is_loopback or ip.is_unspecified:
            new = raw
        elif ip.is_private:
            new = f"10.99.{n // 250}.{n % 250 + 1}"
        else:  # public: documentation ranges (RFC 5737)
            new = f"203.0.113.{n}" if n < 255 else f"198.51.100.{n % 254 + 1}"
        self.ips[raw] = new
        return new

    def _placeholder(self, kind: str, raw: str) -> str:
        key = f"{kind}:{raw.lower()}"
        if key not in self.other:
            self.other[key] = f"{kind}-{sum(k.startswith(kind) for k in self.other) + 1}"
        return self.other[key]

    def text(self, value: str) -> str:
        out = _EMAIL.sub(
            lambda m: f"{self._placeholder('mail', m.group(0))}@example.invalid", value
        )
        out = _FINGERPRINT.sub(
            lambda m: f"{m.group(1)}:{self._placeholder('key', m.group(0))}", out
        )
        for name in sorted(self.servers, key=len, reverse=True):
            out = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", self.servers[name], out)
        out = _FQDN.sub(lambda m: f"{self._placeholder('host', m.group(0))}.example", out)
        out = _IPV4.sub(lambda m: self._ip(m.group(0)), out)
        out = _IPV6.sub(lambda m: self._ip(m.group(0)), out)
        for name in sorted(self.users, key=len, reverse=True):
            out = re.sub(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", self.users[name], out)
        return out


@dataclass(frozen=True)
class ExportResult:
    scenarios: list[dict[str, Any]]
    skipped: list[dict[str, str]]


def _users(events: Iterable[Event], incident: Incident) -> set[str]:
    names = {u for e in events for u in (e.actor_user, e.target_user) if u}
    names |= {str(u) for u in (incident.entities or {}).get("users", [])}
    return {n for n in names if n and len(n) <= 64}


def _line(raw: RawEvent, host: str, r: Redactor) -> str:
    pri = raw.facility * 8 + raw.severity
    when = (raw.event_time or raw.received_at).isoformat()
    app = r.text(raw.program or "-").replace(" ", "_") or "-"
    procid = (raw.procid or "-").replace(" ", "_")
    uid = (raw.fields or {}).get("sender_uid")
    sd = f'[{TRUST_SD_ID} uid="{int(uid)}"]' if isinstance(uid, int) else "-"
    return f"<{pri}>1 {when} {host} {app} {procid} - {sd} {r.text(raw.message)}"


def _labels(
    incident: Incident, rules: list[str], fb: dict[str, Any], r: Redactor
) -> dict[str, Any]:
    labeled_at = str(fb.get("at", ""))[:10]
    common = {
        "notes": r.text(str(fb.get("note") or ""))[:500],
        "labeled_by": f"analyst:{fb.get('by') or 'unknown'}"[:72],
        "labeled_at": labeled_at or date.today().isoformat(),
    }
    if fb.get("verdict") != "true_positive":
        return {"verdict": "benign", "exercises": rules, **common}
    severity = fb.get("severity") or incident.severity.value
    playbook = fb.get("playbook") or (incident.triage or {}).get("suggested_playbook")
    if playbook not in PLAYBOOKS:
        playbook = "investigate"
    return {
        "verdict": "malicious",
        "expected_rules": rules,
        "incidents": [{"rules": rules, "severity": severity, "playbook": playbook}],
        "severity": severity,
        "playbook": playbook,
        **common,
    }


def _scenario(
    session: Session, tenant_id: uuid.UUID, incident: Incident, n: int, tenant_rules: dict[str, Any]
) -> dict[str, Any] | str:
    """The scenario as a dict, or the reason it can't be exported."""
    scope = {TENANT_OPTION: tenant_id}
    alerts = list(
        session.scalars(
            select(Alert).where(Alert.tenant_id == tenant_id, Alert.incident_id == incident.id),
            execution_options=scope,
        )
    )
    rules = sorted({a.rule_id for a in alerts if a.rule_id in RULE_IDS})
    if not rules:
        return "no alerts from rules R01-R12"
    event_ids = sorted({i for a in alerts for i in a.evidence_event_ids})[:MAX_EVENTS]
    events = (
        list(
            session.scalars(
                select(Event).where(Event.tenant_id == tenant_id, Event.id.in_(event_ids)),
                execution_options=scope,
            )
        )
        if event_ids
        else []
    )
    raw_ids = sorted({i for e in events for i in e.raw_refs})[:MAX_LINES]
    raws = (
        list(
            session.scalars(
                select(RawEvent)
                .where(RawEvent.tenant_id == tenant_id, RawEvent.id.in_(raw_ids))
                .order_by(RawEvent.received_at, RawEvent.id),
                execution_options=scope,
            )
        )
        if raw_ids
        else []
    )
    if not raws:
        return "its log lines are gone (retention) or it has none"

    r = Redactor()
    names = {
        s.id: (s.name, s.reported_hostname)
        for s in session.scalars(
            select(Server).where(Server.tenant_id == tenant_id), execution_options=scope
        )
    }
    for raw in raws:  # register names first, so text redaction knows them all
        name, host = names.get(raw.server_id, (str(raw.server_id), None))
        logical = r.server(name)
        for alias in (host, raw.reported_hostname):
            if alias and alias not in r.servers:
                r.servers[alias] = logical
    for user in sorted(_users(events, incident)):
        r.user(user)

    start = raws[0].received_at
    lines = []
    for raw in raws:
        logical = r.server(names.get(raw.server_id, (str(raw.server_id), None))[0])
        lines.append(
            {
                "server": logical,
                "offset_s": round((raw.received_at - start).total_seconds(), 3),
                "line": _line(raw, logical, r),
            }
        )
    fb = incident.feedback or {}
    kind = "atk" if fb.get("verdict") == "true_positive" else "ben"
    short = incident.id.hex[:8]
    scenario = {
        "schema_version": 1,
        "id": f"{kind}-{n:03d}-pilot-{short}",
        "title": f"Pilot incident {short}: {', '.join(rules)}",
        "description": (
            f"Exported from analyst feedback on incident {short} ({len(lines)} redacted lines)."
        ),
        "tags": ["pilot"],
        "source": "pilot",
        "start": start.isoformat(),
        "servers": sorted(set(r.servers.values()), key=lambda s: int(s.split("-")[1])),
        "tenant_config": {"rules": tenant_rules} if tenant_rules else {},
        "events": lines,
        "labels": _labels(incident, rules, fb, r),
    }
    try:
        return Scenario.model_validate(scenario).model_dump(mode="json")
    except ValidationError as exc:
        return "does not fit the eval schema: " + "; ".join(
            f"{'.'.join(map(str, e['loc'][:3]))}: {e['msg']}" for e in exc.errors()[:3]
        )


def export_labeled(
    session: Session, tenant_id: uuid.UUID, *, actor: Actor, since: datetime | None = None
) -> ExportResult:
    """All incidents with feedback (oldest first), as validated eval scenarios."""
    scope = {TENANT_OPTION: tenant_id}
    stmt = select(Incident).where(Incident.tenant_id == tenant_id, Incident.feedback.is_not(None))
    if since is not None:
        stmt = stmt.where(Incident.last_seen >= since)
    stmt = stmt.order_by(Incident.first_seen, Incident.id).limit(MAX_SCENARIOS)
    stored = SettingRepository(session, tenant_id).get_value(RULES_SETTING, {})
    tenant_rules = (
        {k: dict(v) for k, v in stored.items() if k in RULE_IDS and isinstance(v, dict) and v}
        if isinstance(stored, dict)
        else {}
    )
    scenarios: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for incident in session.scalars(stmt, execution_options=scope):
        if (incident.feedback or {}).get("verdict") not in ("true_positive", "false_positive"):
            continue
        out = _scenario(session, tenant_id, incident, len(scenarios) + 1, tenant_rules)
        if isinstance(out, str):
            skipped.append({"incident_id": str(incident.id), "reason": out})
        else:
            scenarios.append(out)
    record(session, tenant_id, actor=actor, event_type=EventType.EVAL_EXPORTED,
           target=f"tenant:{tenant_id}",
           payload={"scenarios": len(scenarios), "skipped": len(skipped),
                    "since": since.isoformat() if since else None})  # fmt: skip
    return ExportResult(scenarios, skipped)
