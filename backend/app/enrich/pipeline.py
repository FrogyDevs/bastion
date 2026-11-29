"""Attach enrichment to new alerts (worker job, between detection and grouping).

An alert's `enrichment` holds what Bastion knew when it was raised:

    {"ips":     {"203.0.113.66": {"country": "NL", "asn": 64500, "lists": ["tor_exit"], ...}},
     "users":   {"alice": {"protected": false, "admin": true, "usual_countries": ["DE"], ...}},
     "servers": {"<server id>": {"name": "web-1", "role": "web", "criticality": "high",
                                 "in_maintenance": false, ...}},
     "flags":   ["tor_exit", "protected_account", "critical_server", ...],
     "source":  {"imported_at": "...", "geo": true, "lists": ["tor_exit", ...]}}

Enrichment is computed once per alert. When a finding grows (detection
updates the row), `enriched_at` is cleared and the alert is enriched again.
Incidents carry the merge of their alerts' enrichment (see `merge`).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.detect.base import in_networks
from app.detect.incidents import IP_FIELDS, USER_FIELDS
from app.enrich import store
from app.enrich.context import ServerContext, protected_accounts, user_context
from app.enrich.summary import flags
from app.models import Alert, Server

log = logging.getLogger(__name__)

BATCH = 500


@dataclass
class EnrichStats:
    alerts: int = 0
    tenants: int = 0


def _ips(entities: Mapping[str, Any]) -> list[str]:
    return sorted({str(v) for f in IP_FIELDS if (v := entities.get(f))})


def _users(entities: Mapping[str, Any]) -> list[str]:
    return sorted({str(v) for f in USER_FIELDS if (v := entities.get(f))})


def _server_ids(alert: Alert) -> list[str]:
    found = {str(s) for s in alert.entities.get("servers") or [] if s}
    if alert.server_id is not None:
        found.add(str(alert.server_id))
    return sorted(found)


def enrich_alert(
    session: Session,
    alert: Alert,
    db: store.EnrichmentDB,
    servers: Mapping[str, Server],
    protected: tuple[str, ...],
    now: datetime,
) -> dict[str, Any]:
    ips: dict[str, Any] = {}
    for ip in _ips(alert.entities):
        info = db.lookup(ip)
        if info is not None:
            ips[info.ip] = info.as_dict()
    users = {
        u: user_context(
            session, alert.tenant_id, u, now, before=alert.first_seen, protected=protected
        ).as_dict()
        for u in _users(alert.entities)[:10]
    }
    server_ctx: dict[str, Any] = {}
    for sid in _server_ids(alert)[:20]:
        server = servers.get(sid)
        if server is None:
            continue
        parsed = ServerContext.of(server)
        ctx = parsed.as_dict(alert.first_seen)
        ctx["name"] = server.name
        if any(in_networks(ip, parsed.admin_networks) for ip in ips):
            ctx["from_admin_network"] = True
        server_ctx[sid] = ctx
    out: dict[str, Any] = {"ips": ips, "users": users, "servers": server_ctx}
    out["flags"] = flags(out)
    out["source"] = {
        "imported_at": db.manifest.get("imported_at"),
        "geo": db.country is not None,
        "asn": db.asn is not None,
        "lists": sorted(db.lists),
    }
    return out


def enrich_tenant(
    session: Session, tenant_id: uuid.UUID, now: datetime, *, limit: int = BATCH
) -> int:
    opt = {TENANT_OPTION: tenant_id}
    alerts = session.scalars(
        select(Alert)
        .where(Alert.enriched_at.is_(None))
        .order_by(Alert.id)
        .limit(limit)
        .with_for_update(skip_locked=True),
        execution_options=opt,
    ).all()
    if not alerts:
        return 0
    servers = {str(s.id): s for s in session.scalars(select(Server), execution_options=opt)}
    protected = protected_accounts(session, tenant_id)
    db = store.current()
    for a in alerts:
        a.enrichment = enrich_alert(session, a, db, servers, protected, now)
        a.enriched_at = now
    session.flush()
    return len(alerts)


def enrich_alerts(session: Session, now: datetime) -> EnrichStats:
    """Enrich pending alerts of every tenant. Caller commits."""
    tenants = session.scalars(
        select(Alert.tenant_id).where(Alert.enriched_at.is_(None)).distinct(),
        execution_options={UNSCOPED_OPTION: True},  # which tenants have work, nothing else
    ).all()
    stats = EnrichStats()
    for tid in tenants:
        n = enrich_tenant(session, tid, now)
        stats.alerts += n
        stats.tenants += 1 if n else 0
    return stats
