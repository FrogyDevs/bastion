"""Approval workflow (WP-20): states, who may decide, expiry, policy changes, second approval."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType
from app.core.config import Settings
from app.core.secretbox import SecretBox
from app.core.tenancy import TENANT_OPTION
from app.core.users import UserError, add_user, update_user
from app.models import ActionProposal, ActionRun, AuditEntry, ProposalStatus, RunStatus, User
from app.respond import approvals
from app.respond.approvals import (
    TRANSITIONS,
    ApprovalError,
    InvalidTransitionError,
    expire_proposals,
    list_proposals,
    move,
    sync_proposals,
)
from app.respond.executor import ExecutorError
from app.respond.pipeline import plan_actions
from app.respond.policy import PolicyEngine
from app.respond.settings import set_response_settings
from app.triage.pipeline import triage_incidents
from tests.conftest import TwoTenants
from tests.test_executor import World, box, world  # noqa: F401 - fixtures
from tests.test_policy import ATTACKER, _enable

S = ProposalStatus
CLI = Actor.system("test")
PLAYBOOK = "account_takeover"  # block_ip, lock_user, kill_sessions (irreversible)


@dataclass
class Flow:
    w: World
    tenant_id: uuid.UUID
    alice: User  # admin
    bob: User  # admin
    vera: User  # viewer
    mallory: User  # admin of tenant B
    p: dict[str, ActionProposal]


def _sync(session: Session, w: World, now: datetime | None = None,
          playbook: str | None = PLAYBOOK) -> dict[str, ActionProposal]:  # fmt: skip
    tenant_id = w.server.tenant_id
    planned = plan_actions(PolicyEngine(session, tenant_id), w.incident, playbook)
    rows = sync_proposals(session, tenant_id, w.incident, planned, now or datetime.now(UTC),
                          actor=CLI)  # fmt: skip
    return {p.action: p for p in rows}


@pytest.fixture
def flow(db_session: Session, world: World, tenants: TwoTenants) -> Flow:  # noqa: F811
    t = tenants.a.id
    users = [add_user(db_session, t, f"{n}@a.example", role=r, actor=CLI)
             for n, r in (("alice", "admin"), ("bob", "admin"), ("vera", "viewer"))]  # fmt: skip
    mallory = add_user(db_session, tenants.b.id, "mallory@b.example", role="admin", actor=CLI)
    return Flow(world, t, *users, mallory, _sync(db_session, world))


def _transitions(session: Session, p: ActionProposal) -> list[tuple[str, str]]:
    rows = session.scalars(
        select(AuditEntry)
        .where(AuditEntry.target == f"action_proposal:{p.id}",
               AuditEntry.event_type == EventType.PROPOSAL_STATUS)
        .order_by(AuditEntry.seq),
        execution_options={TENANT_OPTION: p.tenant_id},
    )  # fmt: skip
    return [(r.payload["from"], r.payload["to"]) for r in rows]


def _approve(session: Session, f: Flow, action: str = "block_ip", user: User | None = None,
             **kw: object) -> ActionProposal:  # fmt: skip
    return approvals.approve(session, f.tenant_id, f.p[action].id,
                             user_id=(user or f.alice).id, **kw)  # type: ignore[arg-type]  # fmt: skip


def _execute(session: Session, f: Flow, action: str = "block_ip", user: User | None = None,
             now: datetime | None = None) -> ActionProposal:  # fmt: skip
    return approvals.execute(session, f.tenant_id, f.p[action].id, user_id=(user or f.alice).id,
                             executor=f.w.executor, now=now)  # fmt: skip


# --- from the plan to proposals ---------------------------------------------------------------
def test_plan_becomes_proposals_once(db_session: Session, flow: Flow) -> None:
    assert set(flow.p) == {"block_ip", "lock_user", "kill_sessions"}
    block = flow.p["block_ip"]
    assert block.status == S.PROPOSED and block.params == {"ip": ATTACKER}
    assert block.expires_at > datetime.now(UTC) + timedelta(hours=23)  # default 24 h
    assert flow.p["kill_sessions"].needs_confirmation and not block.needs_confirmation
    again = _sync(db_session, flow.w)
    assert {a: p.id for a, p in again.items()} == {a: p.id for a, p in flow.p.items()}
    assert len(list_proposals(db_session, flow.tenant_id)) == 3
    created = db_session.scalars(
        select(AuditEntry).where(AuditEntry.event_type == EventType.PROPOSAL_CREATED),
        execution_options={TENANT_OPTION: flow.tenant_id},
    ).all()
    assert len(created) == 3


def test_changed_plan_supersedes_only_untouched_proposals(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow, "block_ip")
    after = _sync(db_session, flow.w, playbook=None)  # the plan is now empty
    assert after == {}
    assert flow.p["block_ip"].status == S.APPROVED  # a person decided: kept
    assert flow.p["lock_user"].status == S.SUPERSEDED
    assert _transitions(db_session, flow.p["lock_user"]) == [("proposed", "superseded")]


def test_triage_creates_proposals(db_session: Session, world: World) -> None:  # noqa: F811
    _enable(db_session, world.server.tenant_id)
    world.incident.triaged_at = None
    triage_incidents(db_session, datetime.now(UTC))
    rows = list_proposals(db_session, world.server.tenant_id, incident_id=world.incident.id)
    assert rows and all(p.status == S.PROPOSED for p in rows)
    assert len(world.incident.proposals or []) == len(rows)


# --- the happy path ---------------------------------------------------------------------------
def test_approve_execute_undo(db_session: Session, flow: Flow) -> None:
    p = _approve(db_session, flow, note="attacker\x1b[31m confirmed")
    assert p.status == S.APPROVED and p.approver_id == flow.alice.id and p.run_id
    assert p.note == "attacker [31m confirmed"
    assert p.expires_at <= datetime.now(UTC) + timedelta(minutes=60)  # execute window
    assert flow.w.transport.calls == []  # approval alone runs nothing
    p = _execute(db_session, flow)
    assert p.status == S.DONE and flow.w.transport.calls[-1][1] == f"block_ip {ATTACKER}"
    p = approvals.undo(db_session, flow.tenant_id, p.id, user_id=flow.bob.id,
                       executor=flow.w.executor)  # fmt: skip
    assert p.status == S.UNDONE and p.undo_run_id
    assert flow.w.transport.calls[-1][1] == f"unblock_ip {ATTACKER}"
    assert _transitions(db_session, p) == [
        ("proposed", "approved"), ("approved", "executing"), ("executing", "done"),
        ("done", "undone"),
    ]  # fmt: skip
    approver = db_session.scalars(
        select(AuditEntry).where(AuditEntry.target == f"action_proposal:{p.id}",
                                 AuditEntry.event_type == EventType.PROPOSAL_STATUS)
        .order_by(AuditEntry.seq).limit(1),
        execution_options={TENANT_OPTION: flow.tenant_id},
    ).one()  # fmt: skip
    assert approver.actor_id == str(flow.alice.id)


def test_failed_execution_can_be_retried(db_session: Session, flow: Flow) -> None:
    from app.respond.ssh import TransportResult

    flow.w.transport.replies = [TransportResult(255, "", "Connection refused")]
    _approve(db_session, flow)
    p = _execute(db_session, flow)
    assert p.status == S.FAILED
    p = _execute(db_session, flow)
    assert p.status == S.DONE and len(flow.w.transport.calls) == 2


def test_stale_executing_proposal_can_be_recovered(db_session: Session, flow: Flow) -> None:
    p = _approve(db_session, flow)
    move(db_session, p, S.EXECUTING, actor=CLI)  # e.g. the process died here
    with pytest.raises(InvalidTransitionError):
        _execute(db_session, flow)
    p = _execute(db_session, flow, now=datetime.now(UTC) + timedelta(minutes=20))
    assert p.status == S.DONE  # marked failed as stale, then retried
    assert len(flow.w.transport.calls) == 1


# --- who may decide ---------------------------------------------------------------------------
@pytest.mark.parametrize("who", ["vera", "inactive", "mallory", "nobody"])
def test_only_active_admins_of_the_tenant_decide(db_session: Session, flow: Flow, who: str) -> None:
    if who == "inactive":
        update_user(db_session, flow.tenant_id, "bob@a.example", actor=CLI, active=False)
    uid = {"vera": flow.vera.id, "inactive": flow.bob.id, "mallory": flow.mallory.id,
           "nobody": uuid.uuid4()}[who]  # fmt: skip
    pid, ex = flow.p["block_ip"].id, flow.w.executor
    for call in (
        lambda: approvals.approve(db_session, flow.tenant_id, pid, user_id=uid),
        lambda: approvals.reject(db_session, flow.tenant_id, pid, user_id=uid),
        lambda: approvals.execute(db_session, flow.tenant_id, pid, user_id=uid, executor=ex),
        lambda: approvals.undo(db_session, flow.tenant_id, pid, user_id=uid, executor=ex),
    ):
        with pytest.raises(ApprovalError, match="only active admins"):
            call()
    assert flow.p["block_ip"].status == S.PROPOSED and flow.w.transport.calls == []


def test_tenant_b_cannot_see_or_decide_tenant_a_proposals(
    db_session: Session, flow: Flow, tenants: TwoTenants
) -> None:
    assert list_proposals(db_session, tenants.b.id) == []
    with pytest.raises(ApprovalError, match="no such proposal"):
        approvals.approve(db_session, tenants.b.id, flow.p["block_ip"].id, user_id=flow.mallory.id)


def test_users_are_validated_and_audited(db_session: Session, flow: Flow) -> None:
    with pytest.raises(UserError):
        add_user(db_session, flow.tenant_id, "alice@a.example", role="admin", actor=CLI)
    with pytest.raises(UserError):
        add_user(db_session, flow.tenant_id, "not-an-email", role="admin", actor=CLI)
    with pytest.raises(UserError):
        add_user(db_session, flow.tenant_id, "x@a.example", role="root", actor=CLI)
    events = db_session.scalars(
        select(AuditEntry.event_type).where(AuditEntry.event_type == EventType.USER_CREATED),
        execution_options={TENANT_OPTION: flow.tenant_id},
    ).all()
    assert len(events) == 3


# --- the state machine ------------------------------------------------------------------------
@pytest.mark.parametrize("start", list(S))
@pytest.mark.parametrize("to", list(S))
def test_every_transition_is_checked(db_session: Session, flow: Flow, start: S, to: S) -> None:
    p = flow.p["lock_user"]
    p.status = start
    if to in TRANSITIONS[start]:
        move(db_session, p, to, actor=CLI, reason="test")
        assert p.status == to and _transitions(db_session, p)[-1] == (start.value, to.value)
    else:
        with pytest.raises(InvalidTransitionError):
            move(db_session, p, to, actor=CLI)
        assert p.status == start and _transitions(db_session, p) == []


OPS = {
    "approve": {S.PROPOSED, S.PENDING_SECOND},
    "reject": {S.PROPOSED, S.PENDING_SECOND, S.APPROVED},
    "execute": {S.APPROVED, S.FAILED},
    "undo": {S.DONE},
}


@pytest.mark.parametrize("op", list(OPS))
@pytest.mark.parametrize("start", list(S))
def test_operations_refuse_wrong_states(db_session: Session, flow: Flow, op: str, start: S) -> None:
    if start in OPS[op]:
        pytest.skip("valid; covered by the flow tests")
    p = flow.p["block_ip"]
    p.status = start
    db_session.flush()
    kw = {"user_id": flow.alice.id}
    with pytest.raises(InvalidTransitionError):
        match op:
            case "approve":
                approvals.approve(db_session, flow.tenant_id, p.id, **kw)
            case "reject":
                approvals.reject(db_session, flow.tenant_id, p.id, **kw)
            case "execute":
                approvals.execute(db_session, flow.tenant_id, p.id, executor=flow.w.executor, **kw)
            case _:
                approvals.undo(db_session, flow.tenant_id, p.id, executor=flow.w.executor, **kw)
    assert p.status == start and flow.w.transport.calls == []


def test_rejected_proposals_never_run(db_session: Session, flow: Flow) -> None:
    p = _approve(db_session, flow)
    p = approvals.reject(db_session, flow.tenant_id, p.id, user_id=flow.bob.id, note="false alarm")
    assert p.status == S.REJECTED and p.rejected_by_id == flow.bob.id and p.note == "false alarm"
    with pytest.raises(InvalidTransitionError):
        _execute(db_session, flow)
    run = db_session.scalars(
        select(ActionRun).where(ActionRun.id == p.run_id),
        execution_options={TENANT_OPTION: flow.tenant_id},
    ).one()
    with pytest.raises(ExecutorError, match="approval workflow"):
        flow.w.executor.run(flow.tenant_id, run.id, actor=CLI)  # nor through the back door
    assert flow.w.transport.calls == []


# --- expiry -----------------------------------------------------------------------------------
def test_expired_proposals_cannot_be_approved(db_session: Session, flow: Flow) -> None:
    later = datetime.now(UTC) + timedelta(days=2)
    with pytest.raises(ApprovalError, match="expired"):
        _approve(db_session, flow, now=later)
    assert flow.p["block_ip"].status == S.EXPIRED


def test_approved_actions_must_run_within_the_window(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow)
    with pytest.raises(ApprovalError, match="expired"):
        _execute(db_session, flow, now=datetime.now(UTC) + timedelta(minutes=61))
    assert flow.p["block_ip"].status == S.EXPIRED and flow.w.transport.calls == []


def test_window_and_ttl_are_configurable(db_session: Session, flow: Flow) -> None:
    _enable(db_session, flow.tenant_id, proposal_ttl_minutes=30, execute_within_minutes=5)
    for p in flow.p.values():
        p.status = S.SUPERSEDED  # make room for fresh proposals with the new TTL
    fresh = _sync(db_session, flow.w)
    assert fresh["block_ip"].expires_at <= datetime.now(UTC) + timedelta(minutes=30)
    flow.p = fresh
    p = _approve(db_session, flow)
    assert p.expires_at <= datetime.now(UTC) + timedelta(minutes=5)
    with pytest.raises(ValueError):
        set_response_settings(db_session, flow.tenant_id, {"execute_within_minutes": 0}, actor=CLI)


def test_worker_expires_due_proposals_of_all_tenants(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow, "block_ip")
    soon = datetime.now(UTC) + timedelta(hours=2)
    assert expire_proposals(db_session, soon) == 1  # only the approved one is due
    assert flow.p["block_ip"].status == S.EXPIRED and flow.p["lock_user"].status == S.PROPOSED
    assert expire_proposals(db_session, datetime.now(UTC) + timedelta(days=2)) == 2
    assert expire_proposals(db_session, datetime.now(UTC) + timedelta(days=3)) == 0
    assert _transitions(db_session, flow.p["lock_user"]) == [("proposed", "expired")]


# --- policy changes between approval and execution -------------------------------------------
def test_policy_is_asked_at_approval(db_session: Session, flow: Flow) -> None:
    set_response_settings(db_session, flow.tenant_id, {"enabled": False}, actor=CLI)
    with pytest.raises(ApprovalError, match="response is switched off"):
        _approve(db_session, flow)
    p = flow.p["block_ip"]
    assert p.status == S.PROPOSED and p.decision and p.decision["allowed"] is False


def test_policy_change_after_approval_is_honored(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow)
    set_response_settings(db_session, flow.tenant_id, {"enabled": False}, actor=CLI)
    p = _execute(db_session, flow)
    assert p.status == S.FAILED and flow.w.transport.calls == []
    assert "response is switched off" in _transitions_reason(db_session, p)


def test_protected_address_added_after_approval_is_honored(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow)
    set_response_settings(db_session, flow.tenant_id, {"protected_networks": [f"{ATTACKER}/32"]},
                          actor=CLI)  # fmt: skip
    assert _execute(db_session, flow).status == S.FAILED and flow.w.transport.calls == []


def test_dry_run_switched_on_after_approval_is_honored(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow)
    set_response_settings(db_session, flow.tenant_id, {"dry_run": True}, actor=CLI)
    assert _execute(db_session, flow).status == S.DONE
    assert flow.w.transport.calls[-1][1] == f"block_ip --dry-run {ATTACKER}"


def test_demoted_approver_blocks_execution(db_session: Session, flow: Flow) -> None:
    _approve(db_session, flow)
    update_user(db_session, flow.tenant_id, "alice@a.example", actor=CLI, role="viewer")
    with pytest.raises(ApprovalError, match="no longer an active admin"):
        _execute(db_session, flow, user=flow.bob)
    assert flow.p["block_ip"].status == S.APPROVED and flow.w.transport.calls == []


def _transitions_reason(session: Session, p: ActionProposal) -> str:
    rows = session.scalars(
        select(AuditEntry).where(AuditEntry.target == f"action_proposal:{p.id}",
                                 AuditEntry.event_type == EventType.PROPOSAL_STATUS)
        .order_by(AuditEntry.seq.desc()).limit(1),
        execution_options={TENANT_OPTION: p.tenant_id},
    ).one()  # fmt: skip
    return str(rows.payload["reason"])


# --- confirmation and second approval -------------------------------------------------------
def test_high_risk_needs_confirmation(db_session: Session, flow: Flow) -> None:
    with pytest.raises(ApprovalError, match="confirmation"):
        _approve(db_session, flow, "kill_sessions")
    assert _approve(db_session, flow, "kill_sessions", confirmed=True).status == S.APPROVED


def test_second_approval_is_off_by_default(db_session: Session, flow: Flow) -> None:
    p = _approve(db_session, flow, "kill_sessions", confirmed=True)
    assert p.status == S.APPROVED and not p.needs_second and p.first_approver_id is None


def test_second_admin_needed_for_high_risk(db_session: Session, flow: Flow) -> None:
    _enable(db_session, flow.tenant_id, second_approval=True)
    assert _approve(db_session, flow, "block_ip").status == S.APPROVED  # low risk: one admin
    p = _approve(db_session, flow, "kill_sessions", confirmed=True)
    assert p.status == S.PENDING_SECOND and p.first_approver_id == flow.alice.id
    assert p.run_id is None
    with pytest.raises(ApprovalError, match="second, different admin"):
        _approve(db_session, flow, "kill_sessions", confirmed=True)
    with pytest.raises(InvalidTransitionError):
        _execute(db_session, flow, "kill_sessions")
    p = _approve(db_session, flow, "kill_sessions", user=flow.bob, confirmed=True)
    assert p.status == S.APPROVED and p.approver_id == flow.bob.id
    assert _execute(db_session, flow, "kill_sessions").status == S.DONE
    assert _transitions(db_session, p)[:2] == [("proposed", "pending_second"),
                                              ("pending_second", "approved")]  # fmt: skip


def test_second_approval_switched_on_after_approval_is_honored(
    db_session: Session, flow: Flow
) -> None:
    p = _approve(db_session, flow, "kill_sessions", confirmed=True)
    run_id = p.run_id
    _enable(db_session, flow.tenant_id, second_approval=True)
    p = _execute(db_session, flow, "kill_sessions")
    assert p.status == S.PENDING_SECOND and flow.w.transport.calls == []
    assert p.first_approver_id == flow.alice.id and p.approver_id is None
    with pytest.raises(ApprovalError, match="second, different admin"):
        _approve(db_session, flow, "kill_sessions", confirmed=True)
    p = _approve(db_session, flow, "kill_sessions", user=flow.bob, confirmed=True)
    assert p.status == S.APPROVED and p.run_id == run_id  # the same approved run
    assert _execute(db_session, flow, "kill_sessions").status == S.DONE


# --- CLI ------------------------------------------------------------------------------------
def test_cli_users_and_proposals(
    db_session: Session,
    flow: Flow,
    tenants: TwoTenants,
    settings: Settings,
    box: SecretBox,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import cli

    monkeypatch.setattr(cli, "get_secretbox", lambda _s: box)
    slug = tenants.a.slug

    def run(*argv: str) -> str:
        return cli.run(list(argv), settings, db_session, transport=flow.w.transport)

    assert "carol@a.example\tadmin" in run("user", "add", "--tenant", slug, "--email",
                                           "carol@a.example", "--role", "admin")  # fmt: skip
    assert "alice@a.example\tadmin\tTrue" in run("user", "list", "--tenant", slug)
    shown = run("incidents", "show", "--tenant", slug, "--id", str(flow.w.incident.id))
    pid = str(flow.p["block_ip"].id)
    assert f"  {pid}\tproposed\tblock_ip ip={ATTACKER}" in shown
    with pytest.raises(cli.CliError, match="only active admins"):
        run("proposals", "approve", "--tenant", slug, "--id", pid, "--as", "vera@a.example")
    with pytest.raises(cli.CliError, match="no such user"):
        run("proposals", "approve", "--tenant", slug, "--id", pid, "--as", "mallory@b.example")
    out = run("proposals", "approve", "--tenant", slug, "--id", pid, "--as", "carol@a.example",
              "--execute")  # fmt: skip
    assert f"{pid}\tdone\tblock_ip" in out and "server said: done block_ip" in out
    assert len(run("proposals", "list", "--tenant", slug, "--open").splitlines()) == 2
    assert run("proposals", "list", "--tenant", tenants.b.slug) == "no proposals"
    undo = run("proposals", "undo", "--tenant", slug, "--id", pid, "--as", "alice@a.example")
    assert f"{pid}\tundone" in undo and "unblock_ip" in undo
    lock = str(flow.p["lock_user"].id)
    out = run("proposals", "reject", "--tenant", slug, "--id", lock, "--as", "bob@a.example",
              "--note", "known admin")  # fmt: skip
    assert f"{lock}\trejected" in out
    cfg = run("tenant", "response", "--tenant", slug, "--second-approval", "on",
              "--execute-within", "10")  # fmt: skip
    assert "approved actions after 10 min; second admin for high-risk: on" in cfg
    assert db_session.scalars(
        select(ActionRun).where(ActionRun.status == RunStatus.DONE),
        execution_options={TENANT_OPTION: flow.tenant_id},
    ).all()
