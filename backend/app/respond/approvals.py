"""The approval workflow between "proposed" and "executed" (WP-20).

    proposed ──▶ pending_second ──▶ approved ──▶ executing ──▶ done ──▶ undone
       │               │               │                        │
       │               │               │                        └▶ failed ──▶ executing (retry)
       └─▶ rejected / expired / superseded (only from proposed)

Rules (all enforced here, in code):
- Only active admins of the proposal's tenant approve, reject, execute or undo.
  Every approver is recorded.
- Unapproved proposals expire after `proposal_ttl_minutes`; once approved, the
  action must start within `execute_within_minutes`. Expired proposals never run.
- With `second_approval` on, high-risk or irreversible actions need a second,
  different admin. The setting is read again at execution time.
- The policy engine is asked again at approval and again (by the executor)
  right before execution, so a policy change in between is honored.
- The executor only runs action runs whose proposal is `executing`.
- Every transition is written to the audit log (PROPOSAL_STATUS, with from and to).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.tenancy import TENANT_OPTION, UNSCOPED_OPTION
from app.models import (
    ActionProposal,
    ActionRun,
    Incident,
    ProposalStatus,
    RunStatus,
    User,
    UserRole,
)
from app.respond.actions import ACTIONS
from app.respond.executor import STALE_RUNNING, Executor, ExecutorError
from app.respond.executor import approve as approve_run
from app.respond.plan import ProposedAction
from app.respond.policy import Decision, PolicyEngine
from app.respond.settings import response_settings

S = ProposalStatus
EXPIRY_ACTOR = Actor.system("approvals")
NOTE_MAX = 500

TRANSITIONS: dict[ProposalStatus, frozenset[ProposalStatus]] = {
    S.PROPOSED: frozenset({S.PENDING_SECOND, S.APPROVED, S.REJECTED, S.EXPIRED, S.SUPERSEDED}),
    S.PENDING_SECOND: frozenset({S.APPROVED, S.REJECTED, S.EXPIRED}),
    # approved -> pending_second: the second-approval setting was switched on meanwhile.
    S.APPROVED: frozenset({S.EXECUTING, S.PENDING_SECOND, S.REJECTED, S.EXPIRED}),
    S.EXECUTING: frozenset({S.DONE, S.FAILED}),
    S.FAILED: frozenset({S.EXECUTING, S.EXPIRED}),
    S.DONE: frozenset({S.UNDONE}),
    S.REJECTED: frozenset(),
    S.EXPIRED: frozenset(),
    S.SUPERSEDED: frozenset(),
    S.UNDONE: frozenset(),
}
_EXPIRABLE = (S.PROPOSED, S.PENDING_SECOND, S.APPROVED, S.FAILED)
_RUN_OK = (RunStatus.DONE, RunStatus.NOOP, RunStatus.DRY_RUN, RunStatus.PARTIAL)


class ApprovalError(RuntimeError):
    """A refused request. Nothing changed except what the message says."""


class ProposalNotFoundError(ApprovalError):
    pass


class NotAllowedError(ApprovalError):
    """The user may not take this decision (not an active admin of the tenant)."""


class InvalidTransitionError(ApprovalError):
    pass


def _now() -> datetime:
    return datetime.now(UTC)


def proposal_key(pa: ProposedAction) -> str:
    raw = json.dumps([pa.action, str(pa.server_id), sorted(pa.params.items())], default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def proposed_action(p: ActionProposal) -> ProposedAction:
    return ProposedAction(p.action, dict(p.params), p.server_id, playbook=p.playbook,
                          alert_id=p.alert_id, reason=p.reason, source="user")  # fmt: skip


def _note(note: str | None) -> str | None:
    if not note:
        return None
    return "".join(ch if ch.isprintable() else " " for ch in note).strip()[:NOTE_MAX] or None


def move(session: Session, p: ActionProposal, to: ProposalStatus, *, actor: Actor,
         reason: str | None = None, **extra: object) -> None:  # fmt: skip
    """The one place a proposal changes state: checked against TRANSITIONS, audited."""
    if to not in TRANSITIONS[p.status]:
        raise InvalidTransitionError(f"a proposal that is {p.status} cannot become {to}")
    before = p.status
    p.status = to
    session.flush()
    record(
        session, p.tenant_id, actor=actor, event_type=EventType.PROPOSAL_STATUS,
        target=f"action_proposal:{p.id}",
        payload={"from": before.value, "to": to.value, "reason": reason, "action": p.action,
                 "server": str(p.server_id), "incident": str(p.incident_id), **extra},
    )  # fmt: skip


# --- reading ---------------------------------------------------------------------------------
def get_proposal(session: Session, tenant_id: uuid.UUID, proposal_id: uuid.UUID, *,
                 lock: bool = True) -> ActionProposal:  # fmt: skip
    stmt = select(ActionProposal).where(ActionProposal.id == proposal_id,
                                        ActionProposal.tenant_id == tenant_id)  # fmt: skip
    if lock:
        stmt = stmt.with_for_update()
    p = session.scalars(stmt, execution_options={TENANT_OPTION: tenant_id}).one_or_none()
    if p is None:
        raise ProposalNotFoundError("no such proposal")
    return p


def list_proposals(session: Session, tenant_id: uuid.UUID, *, incident_id: uuid.UUID | None = None,
                   statuses: Sequence[ProposalStatus] | None = None,
                   limit: int = 100) -> list[ActionProposal]:  # fmt: skip
    stmt = select(ActionProposal).where(ActionProposal.tenant_id == tenant_id)
    if incident_id is not None:
        stmt = stmt.where(ActionProposal.incident_id == incident_id)
    if statuses:
        stmt = stmt.where(ActionProposal.status.in_(list(statuses)))
    stmt = stmt.order_by(ActionProposal.created_at, ActionProposal.id).limit(limit)
    return list(session.scalars(stmt, execution_options={TENANT_OPTION: tenant_id}))


# --- from the planner ------------------------------------------------------------------------
def sync_proposals(session: Session, tenant_id: uuid.UUID, incident: Incident,
                   planned: Sequence[tuple[ProposedAction, Decision]], now: datetime, *,
                   actor: Actor) -> list[ActionProposal]:  # fmt: skip
    """Store the planner's actions as proposals (after each triage).

    A live proposal for the same action, server and parameters is kept with its
    state (only its policy decision is refreshed). Plain `proposed` ones the plan
    no longer contains are superseded; anything a person already acted on stays.
    """
    if incident.tenant_id != tenant_id:
        raise ApprovalError("incident belongs to another tenant")
    live = {
        p.key: p
        for p in list_proposals(
            session,
            tenant_id,
            incident_id=incident.id,
            statuses=(*_EXPIRABLE, S.EXECUTING),
            limit=500,
        )
    }
    ttl = timedelta(minutes=response_settings(session, tenant_id).proposal_ttl_minutes)
    out, seen = [], set()
    for pa, decision in planned:
        key = proposal_key(pa)
        seen.add(key)
        p = live.get(key)
        if p is None:
            spec = ACTIONS[pa.action]
            p = ActionProposal(
                tenant_id=tenant_id, incident_id=incident.id, server_id=pa.server_id,
                action=pa.action, params=dict(pa.params), key=key, playbook=pa.playbook,
                alert_id=pa.alert_id, reason=pa.reason[:500], source=pa.source,
                status=S.PROPOSED, decision=decision.public(),
                needs_confirmation=spec.needs_confirmation, needs_second=False,
                expires_at=now + ttl, confirmed=False,
            )  # fmt: skip
            session.add(p)
            session.flush()
            live[key] = p
            record(
                session, tenant_id, actor=actor, event_type=EventType.PROPOSAL_CREATED,
                target=f"action_proposal:{p.id}",
                payload={"incident": str(incident.id), "server": str(p.server_id),
                         "action": p.action, "params": p.params, "playbook": p.playbook,
                         "allowed": decision.allowed, "expires_at": p.expires_at.isoformat()},
            )  # fmt: skip
        else:
            p.decision = decision.public()
        out.append(p)
    for key, p in live.items():
        if key not in seen and p.status == S.PROPOSED:
            move(session, p, S.SUPERSEDED, actor=actor, reason="no longer in the incident's plan")
    session.flush()
    return out


# --- people ----------------------------------------------------------------------------------
def _admin(session: Session, tenant_id: uuid.UUID, user_id: uuid.UUID, verb: str) -> User:
    user = session.scalars(
        select(User).where(User.id == user_id, User.tenant_id == tenant_id),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()
    if user is None or not user.is_active or user.role != UserRole.ADMIN:
        raise NotAllowedError(f"only active admins of this tenant may {verb} actions")
    return user


def _still_admin(session: Session, tenant_id: uuid.UUID, user_id: uuid.UUID | None) -> bool:
    if user_id is None:
        return False
    try:
        _admin(session, tenant_id, user_id, "approve")
    except ApprovalError:
        return False
    return True


def _expire_if_due(session: Session, p: ActionProposal, now: datetime) -> None:
    if p.status in _EXPIRABLE and p.expires_at <= now:
        move(session, p, S.EXPIRED, actor=EXPIRY_ACTOR, reason="expired",
             expires_at=p.expires_at.isoformat())  # fmt: skip
        raise ApprovalError("the proposal has expired")


def _incident(session: Session, p: ActionProposal) -> Incident:
    incident = session.scalars(
        select(Incident).where(Incident.id == p.incident_id, Incident.tenant_id == p.tenant_id),
        execution_options={TENANT_OPTION: p.tenant_id},
    ).one_or_none()
    if incident is None:
        raise ApprovalError("incident not found")
    return incident


# --- decisions -------------------------------------------------------------------------------
def approve(session: Session, tenant_id: uuid.UUID, proposal_id: uuid.UUID, *,
            user_id: uuid.UUID, confirmed: bool = False, note: str | None = None,
            now: datetime | None = None) -> ActionProposal:  # fmt: skip
    """An admin approves. With second approval required, the first one waits for another admin.

    Raises ApprovalError when refused; an expired proposal is marked expired first,
    so the caller should commit in that case too.
    """
    now = now or _now()
    p = get_proposal(session, tenant_id, proposal_id)
    user = _admin(session, tenant_id, user_id, "approve")
    actor = Actor.user(user.id)
    _expire_if_due(session, p, now)
    if p.status not in (S.PROPOSED, S.PENDING_SECOND):
        raise InvalidTransitionError(f"a proposal that is {p.status} cannot be approved")
    if p.status == S.PENDING_SECOND and p.first_approver_id == user.id:
        raise ApprovalError("a second, different admin must approve this action")
    spec = ACTIONS[p.action]
    if spec.needs_confirmation and not confirmed:
        raise ApprovalError(
            "this action is high-risk or irreversible: approve it with confirmation"
        )

    decision = PolicyEngine(session, tenant_id).evaluate(
        _incident(session, p),
        proposed_action(p),
        phase="propose",
        actor=actor,
        confirmed=confirmed,
    )
    p.decision = decision.public()
    if not decision.allowed:
        session.flush()
        raise ApprovalError(f"policy {decision.reason}")

    settings = response_settings(session, tenant_id)
    p.needs_second = settings.second_approval and spec.needs_confirmation
    p.note = _note(note) or p.note
    if p.status == S.PROPOSED and p.needs_second:
        p.first_approver_id, p.first_approved_at, p.confirmed = user.id, now, confirmed
        move(session, p, S.PENDING_SECOND, actor=actor, reason="first approval")
        return p
    return _final_approval(session, p, user, now, confirmed=confirmed)


def _final_approval(session: Session, p: ActionProposal, user: User, now: datetime, *,
                    confirmed: bool) -> ActionProposal:  # fmt: skip
    actor = Actor.user(user.id)
    p.approver_id, p.approved_at = user.id, now
    p.confirmed = confirmed or p.confirmed
    if p.run_id is None:
        run = approve_run(session, p.tenant_id, _incident(session, p), proposed_action(p),
                          actor=actor, confirmed=p.confirmed)  # fmt: skip
        p.run_id = run.id
    window = timedelta(minutes=response_settings(session, p.tenant_id).execute_within_minutes)
    p.expires_at = now + window
    move(session, p, S.APPROVED, actor=actor, reason="approved",
         second_approver=bool(p.first_approver_id), run=str(p.run_id),
         execute_before=p.expires_at.isoformat())  # fmt: skip
    return p


def reject(session: Session, tenant_id: uuid.UUID, proposal_id: uuid.UUID, *,
           user_id: uuid.UUID, note: str | None = None,
           now: datetime | None = None) -> ActionProposal:  # fmt: skip
    p = get_proposal(session, tenant_id, proposal_id)
    user = _admin(session, tenant_id, user_id, "reject")
    if S.REJECTED not in TRANSITIONS[p.status]:
        raise InvalidTransitionError(f"a proposal that is {p.status} cannot be rejected")
    p.rejected_by_id, p.decided_at, p.note = user.id, now or _now(), _note(note)
    move(session, p, S.REJECTED, actor=Actor.user(user.id), reason="rejected", note=p.note)
    return p


def execute(session: Session, tenant_id: uuid.UUID, proposal_id: uuid.UUID, *,
            user_id: uuid.UUID, executor: Executor,
            now: datetime | None = None) -> ActionProposal:  # fmt: skip
    """Start an approved action (or retry a failed one) through the executor.

    The executor asks the policy engine again; a denial there fails the run.
    """
    now = now or _now()
    p = get_proposal(session, tenant_id, proposal_id)
    user = _admin(session, tenant_id, user_id, "execute")
    actor = Actor.user(user.id)
    if p.status == S.EXECUTING and p.updated_at <= now - STALE_RUNNING:
        move(session, p, S.FAILED, actor=EXPIRY_ACTOR, reason="stale: no result from the executor")
    _expire_if_due(session, p, now)
    if p.status not in (S.APPROVED, S.FAILED):
        raise InvalidTransitionError(f"a proposal that is {p.status} cannot be executed")
    if p.run_id is None:
        raise ApprovalError("the proposal has no approved action run")

    # Re-check what may have changed since approval.
    if not _still_admin(session, tenant_id, p.approver_id) or (
        p.first_approver_id is not None
        and not _still_admin(session, tenant_id, p.first_approver_id)
    ):
        raise ApprovalError("an approver is no longer an active admin: the action must be "
                            "proposed and approved again")  # fmt: skip
    spec = ACTIONS[p.action]
    if (
        response_settings(session, tenant_id).second_approval
        and spec.needs_confirmation
        and (p.first_approver_id is None)
    ):
        p.first_approver_id, p.first_approved_at = p.approver_id, p.approved_at
        p.approver_id = p.approved_at = None
        p.needs_second = True
        move(session, p, S.PENDING_SECOND, actor=actor,
             reason="second approval was switched on after the approval")  # fmt: skip
        return p

    move(session, p, S.EXECUTING, actor=actor, reason="started", run=str(p.run_id))
    executor.commit()  # the proposal is durably "executing" before anything happens
    try:
        run = executor.run(tenant_id, p.run_id, actor=actor)
    except ExecutorError as exc:
        move(session, p, S.FAILED, actor=actor, reason=str(exc)[:300])
        executor.commit()
        raise ApprovalError(str(exc)) from None
    ok = run.status in _RUN_OK
    move(session, p, S.DONE if ok else S.FAILED, actor=actor,
         reason=run.status.value if ok else (run.error or "failed")[:300],
         run_status=run.status.value)  # fmt: skip
    p.decided_at = now
    session.flush()
    executor.commit()
    return p


def undo(session: Session, tenant_id: uuid.UUID, proposal_id: uuid.UUID, *, user_id: uuid.UUID,
         executor: Executor, confirmed: bool = False) -> ActionProposal:  # fmt: skip
    """Revert a done action. Undo is never blocked by expiry; the policy still applies."""
    p = get_proposal(session, tenant_id, proposal_id)
    user = _admin(session, tenant_id, user_id, "undo")
    if p.status != S.DONE or p.run_id is None:
        raise InvalidTransitionError(f"a proposal that is {p.status} cannot be undone")
    try:
        run: ActionRun = executor.undo(tenant_id, p.run_id, actor=Actor.user(user.id),
                                       confirmed=confirmed)  # fmt: skip
    except ExecutorError as exc:
        raise ApprovalError(str(exc)) from None
    p.undo_run_id = run.id
    undone = run.status in (RunStatus.DONE, RunStatus.NOOP)
    if undone:
        move(session, p, S.UNDONE, actor=Actor.user(user.id), reason="undone",
             undo_run=str(run.id))  # fmt: skip
    session.flush()
    executor.commit()
    if not undone:
        raise ApprovalError(f"undo {run.status}: {run.error or 'see the action run'}")
    return p


# --- worker ----------------------------------------------------------------------------------
def expire_proposals(session: Session, now: datetime, limit: int = 500) -> int:
    """Mark every due proposal expired (all tenants). Returns how many."""
    due = session.scalars(
        select(ActionProposal)
        .where(ActionProposal.status.in_(_EXPIRABLE), ActionProposal.expires_at <= now)
        .order_by(ActionProposal.expires_at)
        .limit(limit)
        .with_for_update(skip_locked=True),
        execution_options={UNSCOPED_OPTION: True},
    ).all()
    for p in due:
        move(session, p, S.EXPIRED, actor=EXPIRY_ACTOR, reason="expired",
             expires_at=p.expires_at.isoformat())  # fmt: skip
    return len(due)


def proposal_runs(session: Session, p: ActionProposal) -> list[ActionRun]:
    """The proposal's action run and, if any, its undo run."""
    ids = [i for i in (p.run_id, p.undo_run_id) if i is not None]
    if not ids:
        return []
    return list(
        session.scalars(
            select(ActionRun)
            .where(ActionRun.tenant_id == p.tenant_id, ActionRun.id.in_(ids))
            .order_by(ActionRun.created_at),
            execution_options={TENANT_OPTION: p.tenant_id},
        )
    )
