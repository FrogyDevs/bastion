"""Policy engine (WP-18): decides, in code, whether a proposed action may happen.

Every proposed action passes through `PolicyEngine.evaluate` twice: once when it
is proposed (phase "propose", shown to the approver) and once right before it
runs (phase "execute"). Only an allowed execute-phase decision yields an
`AllowedAction`, the one object the executor (WP-19) accepts. It cannot be built
anywhere else, so nothing reaches a server without passing this engine.

Checks, in this order; every failing check is reported, the first one is the
reason shown:
  unknown_action, invalid_params           the catalog and its strict schemas
  server_not_in_incident, server_inactive  the server must be in the incident and active
  target_not_in_incident                   the user/address/key/file/unit must come
                                           from the incident's own alerts on that server
  protected_account                        root, bastion and the tenant's protected list
  protected_address                        loopback etc., protected, SOC and admin networks
  isolation_unsafe                         isolate needs the SOC networks configured
  response_disabled                        tenant switch, off by default
  incident_closed                          (execute) resolved or false-positive incidents
  confirmation_required                    (execute) irreversible or high-risk actions
  rate_limited                             (execute) per tenant, per server, isolations;
                                           undo actions are exempt and not counted

Every decision, allowed or denied, is written to the audit log.
Decisions are deterministic: the same inputs and the same audit history give
the same decision and the same reason.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Literal

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.tenancy import TENANT_OPTION
from app.enrich.context import protected_accounts
from app.models import Alert, AuditEntry, Incident, Server, ServerStatus
from app.models.incidents import OPEN_STATUSES
from app.respond.actions import ACTIONS, validate_params
from app.respond.plan import ProposedAction
from app.respond.settings import ResponseSettings, response_settings
from app.respond.targets import Target, collect

Phase = Literal["propose", "execute"]
Network = ipaddress.IPv4Network | ipaddress.IPv6Network

ALWAYS_PROTECTED: tuple[Network, ...] = tuple(
    ipaddress.ip_network(n)
    for n in ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
              "::/128", "::1/128", "fe80::/10", "ff00::/8")
)  # fmt: skip
USER_TARGETS = {"user", "ssh_key"}
BLOCKING = {"block_ip"}
# Undo actions restore access: never rate-limited and not counted (they still pass every
# other check and need an admin).
UNDO_ACTIONS = tuple(sorted(a.id for a in ACTIONS.values() if a.undo_of is not None))
ACTIVE_SERVER = {ServerStatus.ACTIVE, ServerStatus.SILENT}

TEXT = {
    "unknown_action": "this action is not in the catalog",
    "invalid_params": "the parameters are not valid",
    "server_not_in_incident": "the server is not part of this incident",
    "server_inactive": "the server is not active",
    "target_not_in_incident": "the target does not appear in this incident's alerts on that server",
    "protected_account": "the account is protected",
    "protected_address": "the address is protected (admin, SOC, break-glass or local)",
    "isolation_unsafe": "isolation needs the SOC networks configured first",
    "response_disabled": "response is switched off for this tenant",
    "incident_closed": "the incident is closed",
    "confirmation_required": "this action needs explicit confirmation",
    "rate_limited": "too many actions in the last hour",
}


class PolicyBypassError(RuntimeError):
    """Raised when code tries to build an AllowedAction without the policy engine."""


@dataclass(frozen=True)
class Check:
    code: str
    detail: str = ""

    def text(self) -> str:
        return TEXT[self.code] + (f" ({self.detail})" if self.detail else "")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    phase: Phase
    action: str
    failed: tuple[Check, ...]
    needs_confirmation: bool
    dry_run: bool
    risk: str | None

    @property
    def reason(self) -> str:
        if self.allowed:
            extra = " in dry-run mode" if self.dry_run else ""
            return f"allowed{extra}" + (", after confirmation" if self.needs_confirmation else "")
        return f"denied: {self.failed[0].text()}"

    def public(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "phase": self.phase,
            "reason": self.reason,
            "codes": [c.code for c in self.failed],
            "needs_confirmation": self.needs_confirmation,
            "dry_run": self.dry_run,
            "risk": self.risk,
        }


_GRANT = object()


class AllowedAction:
    """Proof that the policy engine allowed this exact action. Only the engine makes these."""

    __slots__ = ("action", "audit_seq", "decision", "dry_run", "incident_id", "params",
                 "server_id", "tenant_id")  # fmt: skip

    def __init__(self, key: object, *, tenant_id: uuid.UUID, incident_id: uuid.UUID,
                 proposed: ProposedAction, decision: Decision, audit_seq: int) -> None:  # fmt: skip
        if key is not _GRANT or not decision.allowed or decision.phase != "execute":
            raise PolicyBypassError("actions can only be allowed by the policy engine")
        self.tenant_id = tenant_id
        self.incident_id = incident_id
        self.action = proposed.action
        self.params = dict(proposed.params)
        self.server_id = proposed.server_id
        self.decision = decision
        self.dry_run = decision.dry_run
        self.audit_seq = audit_seq


class PolicyEngine:
    def __init__(self, session: Session, tenant_id: uuid.UUID) -> None:
        self.session = session
        self.tenant_id = tenant_id
        self.settings: ResponseSettings = response_settings(session, tenant_id)
        self.protected = frozenset(protected_accounts(session, tenant_id))
        self._targets: dict[uuid.UUID, frozenset[tuple[str, uuid.UUID, tuple[str, ...]]]] = {}
        self._servers: dict[uuid.UUID, Server | None] = {}

    # --- context -----------------------------------------------------------------------------
    def alert_rows(
        self, incident: Incident
    ) -> list[tuple[str, dict[str, Any], uuid.UUID | None, int]]:
        """(rule_id, entities, server_id, alert_id) of the incident's alerts, tenant-scoped."""
        rows = self.session.execute(
            select(Alert.rule_id, Alert.entities, Alert.server_id, Alert.id)
            .where(Alert.incident_id == incident.id)
            .order_by(Alert.id),
            execution_options={TENANT_OPTION: self.tenant_id},
        ).all()
        return [(r[0], r[1] or {}, r[2], r[3]) for r in rows]

    def targets(self, incident: Incident) -> list[Target]:
        return collect(self.alert_rows(incident))

    def _target_keys(self, incident: Incident) -> frozenset[tuple[str, uuid.UUID, tuple[str, ...]]]:
        if incident.id not in self._targets:
            self._targets[incident.id] = frozenset(
                (t.kind, t.server_id, t.value) for t in self.targets(incident)
            )
        return self._targets[incident.id]

    def _server(self, server_id: uuid.UUID) -> Server | None:
        if server_id not in self._servers:
            self._servers[server_id] = self.session.scalars(
                select(Server).where(Server.id == server_id),
                execution_options={TENANT_OPTION: self.tenant_id},
            ).one_or_none()
        return self._servers[server_id]

    def _protected_nets(self, server: Server | None) -> list[Network]:
        nets: list[Network] = [*ALWAYS_PROTECTED, *self.settings.protected_networks,
                               *self.settings.soc_networks]  # fmt: skip
        for n in (server.admin_networks if server else None) or []:
            try:
                nets.append(ipaddress.ip_network(str(n), strict=False))
            except ValueError:
                continue
        return nets

    def _executed_last_hour(self, *, server: str | None = None, action: str | None = None) -> int:
        p = AuditEntry.payload
        conds = [
            AuditEntry.event_type == EventType.POLICY_DECISION.value,
            AuditEntry.timestamp >= func.now() - timedelta(hours=1),
            p["phase"].astext == "execute",
            p["allowed"].as_boolean().is_(True),
            p["dry_run"].as_boolean().is_(False),
            p["action"].astext.notin_(UNDO_ACTIONS),
        ]
        if server is not None:
            conds.append(p["server"].astext == server)
        if action is not None:
            conds.append(p["action"].astext == action)
        n = self.session.scalar(
            select(func.count()).select_from(AuditEntry).where(and_(*conds)),
            execution_options={TENANT_OPTION: self.tenant_id},
        )
        return int(n or 0)

    # --- the decision ------------------------------------------------------------------------
    def check(self, incident: Incident, proposed: ProposedAction, *, phase: Phase,
              confirmed: bool = False) -> Decision:  # fmt: skip
        """Pure decision (reads only). `evaluate` also audits it."""
        failed: list[Check] = []
        spec = ACTIONS.get(proposed.action)
        if spec is None:
            return Decision(False, phase, proposed.action, (Check("unknown_action"),), False,
                            self.settings.dry_run, None)  # fmt: skip
        params, error = validate_params(proposed.action, dict(proposed.params))
        if params is None:
            failed.append(Check("invalid_params", error or ""))
        server = self._server(proposed.server_id)
        in_incident = str(proposed.server_id) in {
            str(s) for s in (incident.entities or {}).get("servers") or []
        }
        if server is None or not in_incident:
            failed.append(Check("server_not_in_incident"))
        elif server.status not in ACTIVE_SERVER:
            failed.append(Check("server_inactive", server.status.value))
        if params is not None:
            values = params.model_dump()
            if spec.target != "server":
                wanted = (spec.target, proposed.server_id, _value(spec.target, values))
                if wanted not in self._target_keys(incident):
                    failed.append(Check("target_not_in_incident"))
            user = values.get("user")
            if spec.target in USER_TARGETS and user in self.protected:
                failed.append(Check("protected_account", str(user)))
            if proposed.action in BLOCKING:
                addr = ipaddress.ip_address(values["ip"])
                if any(
                    addr in n for n in self._protected_nets(server) if n.version == addr.version
                ):
                    failed.append(Check("protected_address", str(addr)))
        if proposed.action == "isolate_server" and not self.settings.soc_networks:
            failed.append(Check("isolation_unsafe"))
        if not self.settings.enabled:
            failed.append(Check("response_disabled"))
        if phase == "execute":
            if incident.status not in OPEN_STATUSES and spec.undo_of is None:
                failed.append(Check("incident_closed", incident.status.value))
            if spec.needs_confirmation and not confirmed:
                failed.append(Check("confirmation_required"))
            if not failed and not self.settings.dry_run and spec.undo_of is None:
                limits = self.settings.rate_limits
                sid = str(proposed.server_id)
                if self._executed_last_hour() >= limits.per_hour:
                    failed.append(Check("rate_limited", f"{limits.per_hour} per tenant"))
                elif self._executed_last_hour(server=sid) >= limits.per_server_per_hour:
                    failed.append(Check("rate_limited", f"{limits.per_server_per_hour} per server"))
                elif (
                    proposed.action == "isolate_server"
                    and self._executed_last_hour(action="isolate_server") >= limits.isolate_per_hour
                ):
                    failed.append(Check("rate_limited", f"{limits.isolate_per_hour} isolations"))
        return Decision(
            allowed=not failed,
            phase=phase,
            action=proposed.action,
            failed=tuple(failed),
            needs_confirmation=spec.needs_confirmation,
            dry_run=self.settings.dry_run,
            risk=spec.risk.value,
        )

    def evaluate(self, incident: Incident, proposed: ProposedAction, *, phase: Phase,
                 actor: Actor, confirmed: bool = False) -> Decision:  # fmt: skip
        decision = self.check(incident, proposed, phase=phase, confirmed=confirmed)
        self._audit(incident, proposed, decision, actor, confirmed)
        return decision

    def authorize(self, incident: Incident, proposed: ProposedAction, *, actor: Actor,
                  confirmed: bool = False) -> tuple[Decision, AllowedAction | None]:  # fmt: skip
        """The final gate before execution. Returns the grant only when allowed."""
        decision = self.check(incident, proposed, phase="execute", confirmed=confirmed)
        entry = self._audit(incident, proposed, decision, actor, confirmed)
        if not decision.allowed:
            return decision, None
        grant = AllowedAction(
            _GRANT,
            tenant_id=self.tenant_id,
            incident_id=incident.id,
            proposed=proposed,
            decision=decision,
            audit_seq=entry.seq,
        )
        return decision, grant

    def _audit(self, incident: Incident, proposed: ProposedAction, decision: Decision,
               actor: Actor, confirmed: bool) -> AuditEntry:  # fmt: skip
        return record(
            self.session,
            self.tenant_id,
            actor=actor,
            event_type=EventType.POLICY_DECISION,
            target=f"incident:{incident.id}",
            payload={
                "action": proposed.action,
                "params": {k: str(v) for k, v in proposed.params.items()},
                "server": str(proposed.server_id),
                "source": proposed.source,
                "confirmed": confirmed,
                **decision.public(),
            },
        )


def _value(kind: str, values: dict[str, Any]) -> tuple[str, ...]:
    """The target value an action's validated parameters point at."""
    match kind:
        case "ip":
            return (values["ip"],)
        case "user":
            return (values["user"],)
        case "ssh_key":
            return (values["user"], values["fingerprint"])
        case "cron_file":
            return (values["file"],)
        case "unit":
            return (values["unit"],)
    return ()
