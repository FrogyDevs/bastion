"""Runs approved, policy-checked response actions on servers over SSH (WP-19).

    approve() ─▶ ActionRun (approved) ─▶ Executor.run() ─▶ PolicyEngine.authorize()
                                              │                   │
                                              │            AllowedAction (or denied: failed)
                                              ▼
                                      Executor.execute(grant, run) ─▶ SSH ─▶ bastion-action

- Nothing runs without an `ActionRun` in state approved (or failed, for a
  retry) *and* a fresh `AllowedAction` from the policy engine for exactly that
  action, server, incident and parameters.
- The run is stored as `running` (and committed) before the server is
  contacted, so a crash never loses the fact that something was attempted.
- Only the server's own answer can mark a run done/noop/dry_run/partial. Any
  SSH error, timeout, rejection or unreadable answer marks it failed. Server
  actions are idempotent, so a failed run may simply be retried.
- Snapshots (the state before) and results are redacted before storing. The
  undo data itself stays on the server (/var/lib/bastion).
- Every step is audited: approved, started, executed or failed, undone.

The approval workflow (WP-20, app/respond/approvals.py) is the only way in: a run
executes only while its proposal is `executing`.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.audit import Actor, EventType, record
from app.core.redaction import redact
from app.core.secretbox import SecretBox, SecretBoxError
from app.core.tenancy import TENANT_OPTION
from app.models import ActionProposal, ActionRun, Incident, ProposalStatus, RunStatus, Server
from app.respond.actions import ACTIONS, validate_params
from app.respond.plan import ProposedAction
from app.respond.policy import AllowedAction, PolicyBypassError, PolicyEngine
from app.respond.ssh import (
    SshConfigError,
    SshTarget,
    Transport,
    TransportResult,
    build_command,
    load_private_key,
    parse_host_key,
    parse_ssh_host,
)

EXECUTOR_ACTOR = Actor.system("executor")
STALE_RUNNING = timedelta(minutes=15)
MAX_STORED = 16 * 1024
_SERVER_STATUS = {
    "done": RunStatus.DONE,
    "noop": RunStatus.NOOP,
    "dry_run": RunStatus.DRY_RUN,
    "partial": RunStatus.PARTIAL,
}


class ExecutorError(RuntimeError):
    """Refused before anything was sent to a server."""


def actor_label(actor: Actor) -> str:
    return f"{actor.type.value}:{actor.id or '-'}"[:200]


def _now() -> datetime:
    return datetime.now(UTC)


def _clean(text: str, limit: int = 300) -> str:
    """Server and ssh output is untrusted: printable, short, redacted."""
    flat = "".join(ch if ch.isprintable() else " " for ch in text).strip()
    return str(redact(flat))[:limit]


def _capped(value: Any) -> Any:
    data = redact(value)
    if len(json.dumps(data, default=str)) > MAX_STORED:
        return {"truncated": True}
    return data


def _load_run(session: Session, tenant_id: uuid.UUID, run_id: uuid.UUID) -> ActionRun:
    run = session.scalars(
        select(ActionRun)
        .where(ActionRun.id == run_id, ActionRun.tenant_id == tenant_id)
        .with_for_update(),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()
    if run is None:
        raise ExecutorError("no such action run")
    return run


def _load(session: Session, model: type[Any], tenant_id: uuid.UUID, obj_id: uuid.UUID) -> Any:
    return session.scalars(
        select(model).where(model.id == obj_id, model.tenant_id == tenant_id),
        execution_options={TENANT_OPTION: tenant_id},
    ).one_or_none()


def approve(
    session: Session,
    tenant_id: uuid.UUID,
    incident: Incident,
    proposed: ProposedAction,
    *,
    actor: Actor,
    confirmed: bool = False,
    undo_of: uuid.UUID | None = None,
) -> ActionRun:
    """Record a person's approval of one action. Nothing runs yet."""
    if incident.tenant_id != tenant_id:
        raise ExecutorError("incident belongs to another tenant")
    validated, reason = validate_params(proposed.action, proposed.params)
    if validated is None:
        raise ExecutorError(reason or "invalid action")
    run = ActionRun(
        tenant_id=tenant_id,
        incident_id=incident.id,
        server_id=proposed.server_id,
        action=proposed.action,
        params=validated.model_dump(mode="json"),
        status=RunStatus.APPROVED,
        approved_by=actor_label(actor),
        approved_at=_now(),
        confirmed=confirmed,
        undo_of=undo_of,
    )
    session.add(run)
    session.flush()
    record(
        session,
        tenant_id,
        actor=actor,
        event_type=EventType.ACTION_APPROVED,
        target=f"action_run:{run.id}",
        payload={"incident": str(incident.id), "server": str(run.server_id),
                 "action": run.action, "params": run.params, "confirmed": confirmed,
                 "undo_of": str(undo_of) if undo_of else None},
    )  # fmt: skip
    return run


def list_runs(
    session: Session, tenant_id: uuid.UUID, incident_id: uuid.UUID | None = None, limit: int = 100
) -> list[ActionRun]:
    stmt = select(ActionRun).where(ActionRun.tenant_id == tenant_id)
    if incident_id is not None:
        stmt = stmt.where(ActionRun.incident_id == incident_id)
    return list(
        session.scalars(
            stmt.order_by(ActionRun.created_at.desc()).limit(limit),
            execution_options={TENANT_OPTION: tenant_id},
        )
    )


@dataclass(frozen=True)
class Outcome:
    status: RunStatus
    error: str | None = None
    snapshot: dict[str, Any] | None = None
    result: dict[str, Any] | None = None


def interpret(res: TransportResult, *, action: str, dry_run: bool) -> Outcome:
    """Map ssh + bastion-action output to a run status. Anything unexpected is a failure."""
    if res.timed_out:
        return Outcome(RunStatus.FAILED, "timed out; the outcome on the server is unknown "
                       "(actions are idempotent, a retry is safe)")  # fmt: skip
    lines = [ln for ln in res.stdout.splitlines() if ln.strip()]
    if not lines:
        why = _clean(res.stderr.splitlines()[-1]) if res.stderr.strip() else f"exit {res.exit_code}"
        return Outcome(RunStatus.FAILED, f"ssh failed: {why}")
    try:
        answer = json.loads(lines[-1])
    except ValueError:
        return Outcome(RunStatus.FAILED, "unreadable answer from the server")
    if not isinstance(answer, dict) or answer.get("v") != 1:
        return Outcome(RunStatus.FAILED, "unexpected answer from the server")
    server_status = answer.get("status")
    message = _clean(str(answer.get("message", "")))
    before = answer.get("before") if isinstance(answer.get("before"), dict) else None
    result = {
        "status": str(server_status)[:20],
        "message": message,
        "changed": answer.get("changed") is True,
        "after": answer.get("after") if isinstance(answer.get("after"), dict) else None,
    }
    snapshot = _capped(before) if before is not None else None
    result = _capped(result)
    if server_status in ("rejected", "failed"):
        return Outcome(RunStatus.FAILED, f"{server_status} by the server: {message}",
                       snapshot, result)  # fmt: skip
    if answer.get("action") != action:
        return Outcome(RunStatus.FAILED, "the server answered for a different action")
    status = _SERVER_STATUS.get(str(server_status))
    if status is None:
        return Outcome(RunStatus.FAILED, "unknown status from the server", snapshot, result)
    expected_exit = 3 if status is RunStatus.PARTIAL else 0
    if res.exit_code != expected_exit:
        return Outcome(RunStatus.FAILED, f"exit {res.exit_code} does not match '{server_status}'",
                       snapshot, result)  # fmt: skip
    if dry_run and status not in (RunStatus.DRY_RUN, RunStatus.NOOP):
        return Outcome(RunStatus.FAILED, "the server did not treat this as a dry run",
                       snapshot, result)  # fmt: skip
    if not dry_run and status is RunStatus.DRY_RUN:
        return Outcome(RunStatus.FAILED, "the server only did a dry run", snapshot, result)
    return Outcome(status, message if status is RunStatus.PARTIAL else None, snapshot, result)


class Executor:
    def __init__(self, session: Session, box: SecretBox, transport: Transport, *,
                 commit: Callable[[], None] | None = None) -> None:  # fmt: skip
        self.session = session
        self.box = box
        self.transport = transport
        self.commit = commit or session.commit

    # --- entry points ------------------------------------------------------------------------
    def run(self, tenant_id: uuid.UUID, run_id: uuid.UUID, *, actor: Actor) -> ActionRun:
        """Policy-check and execute an approved run. Finished runs are returned as they are."""
        run = _load_run(self.session, tenant_id, run_id)
        if run.status == RunStatus.RUNNING:
            started = run.started_at or run.updated_at
            if started > _now() - STALE_RUNNING:
                raise ExecutorError("this action is already running")
        elif run.status not in (RunStatus.APPROVED, RunStatus.FAILED):
            return run  # done, noop, dry_run, partial or undone: never run twice
        self._require_proposal(run)
        incident = _load(self.session, Incident, tenant_id, run.incident_id)
        if incident is None:
            raise ExecutorError("incident not found")
        proposed = ProposedAction(run.action, dict(run.params), run.server_id, source="user")
        engine = PolicyEngine(self.session, tenant_id)
        decision, grant = engine.authorize(incident, proposed, actor=actor,
                                           confirmed=run.confirmed)  # fmt: skip
        if grant is None:
            return self._finish(run, Outcome(RunStatus.FAILED, f"policy {decision.reason}"),
                                actor, stage="policy")  # fmt: skip
        return self.execute(grant, run, actor=actor)

    def undo(self, tenant_id: uuid.UUID, run_id: uuid.UUID, *, actor: Actor,
             confirmed: bool = False) -> ActionRun:  # fmt: skip
        original = _load_run(self.session, tenant_id, run_id)
        spec = ACTIONS.get(original.action)
        if spec is None or spec.undo is None:
            raise ExecutorError("this action cannot be undone")
        existing = self.session.scalars(
            select(ActionRun).where(ActionRun.tenant_id == tenant_id,
                                    ActionRun.undo_of == original.id),
            execution_options={TENANT_OPTION: tenant_id},
        ).one_or_none()  # fmt: skip
        if existing is not None:
            return self.run(tenant_id, existing.id, actor=actor)
        if original.status not in (RunStatus.DONE, RunStatus.PARTIAL):
            # A noop changed nothing, so undoing it could revert someone else's change.
            raise ExecutorError(
                f"only done or partial actions can be undone, not {original.status}"
            )
        incident = _load(self.session, Incident, tenant_id, original.incident_id)
        if incident is None:
            raise ExecutorError("incident not found")
        proposed = ProposedAction(spec.undo, dict(original.params), original.server_id,
                                  source="user")  # fmt: skip
        undo_run = approve(self.session, tenant_id, incident, proposed, actor=actor,
                           confirmed=confirmed, undo_of=original.id)  # fmt: skip
        return self.run(tenant_id, undo_run.id, actor=actor)

    def _require_proposal(self, run: ActionRun) -> None:
        """Runs belong to the approval workflow (WP-20): an action runs only while its
        proposal is `executing`; an undo only while the original proposal is `done`."""
        own, wanted = (run.id, ProposalStatus.EXECUTING) if run.undo_of is None else (
            run.undo_of, ProposalStatus.DONE)  # fmt: skip
        p = self.session.scalars(
            select(ActionProposal).where(ActionProposal.tenant_id == run.tenant_id,
                                         ActionProposal.run_id == own),
            execution_options={TENANT_OPTION: run.tenant_id},
        ).one_or_none()  # fmt: skip
        if p is None or p.status != wanted:
            raise ExecutorError("only actions approved through the approval workflow run "
                                f"(proposal is {p.status if p else 'missing'})")  # fmt: skip

    # --- the one place that talks to servers ---------------------------------------------------
    def execute(self, grant: AllowedAction, run: ActionRun, *, actor: Actor) -> ActionRun:
        if not isinstance(grant, AllowedAction):
            raise PolicyBypassError(
                "the executor only accepts actions allowed by the policy engine"
            )
        if (grant.tenant_id, grant.incident_id, grant.server_id, grant.action) != (
            run.tenant_id,
            run.incident_id,
            run.server_id,
            run.action,
        ) or validate_params(grant.action, grant.params)[0] != validate_params(
            run.action, run.params
        )[0]:
            raise PolicyBypassError("the policy grant does not match this action run")
        if run.status not in (RunStatus.APPROVED, RunStatus.FAILED, RunStatus.RUNNING):
            raise ExecutorError(f"action run is {run.status}")
        self._require_proposal(run)

        server: Server | None = _load(self.session, Server, run.tenant_id, run.server_id)
        if server is None:
            return self._finish(run, Outcome(RunStatus.FAILED, "server not found"), actor)
        try:
            if not server.ssh_host or not server.ssh_host_key:
                raise SshConfigError("the server has no SSH address or pinned host key")
            target = SshTarget(parse_ssh_host(server.ssh_host), server.ssh_port,
                               parse_host_key(server.ssh_host_key))  # fmt: skip
            command = build_command(run.action, run.params, dry_run=grant.dry_run)
            key = load_private_key(self.session, self.box, run.tenant_id)
        except (SshConfigError, SecretBoxError) as exc:
            return self._finish(run, Outcome(RunStatus.FAILED, str(exc)), actor, stage="setup")
        if key is None:
            return self._finish(run, Outcome(RunStatus.FAILED, "no executor key for this tenant"),
                                actor, stage="setup")  # fmt: skip

        run.status = RunStatus.RUNNING
        run.attempts += 1
        run.started_at = _now()
        run.finished_at = None
        run.dry_run = grant.dry_run
        run.error = None
        record(
            self.session, run.tenant_id, actor=actor, event_type=EventType.ACTION_STARTED,
            target=f"action_run:{run.id}",
            payload={"command": command, "server": str(server.id), "host": target.host,
                     "attempt": run.attempts, "dry_run": grant.dry_run,
                     "policy_audit_seq": grant.audit_seq},
        )  # fmt: skip
        self.commit()  # durable before anything touches the server

        try:
            res = self.transport.run(target, key, command)
        except Exception as exc:  # a broken transport must never leave the run "running"
            res = TransportResult(255, "", f"transport error: {type(exc).__name__}")
        finally:
            del key
        return self._finish(run, interpret(res, action=run.action, dry_run=grant.dry_run), actor,
                            stage="server")  # fmt: skip

    # --- bookkeeping ---------------------------------------------------------------------------
    def _finish(
        self, run: ActionRun, out: Outcome, actor: Actor, *, stage: str = "server"
    ) -> ActionRun:
        run.status = out.status
        run.error = out.error
        if out.snapshot is not None and run.snapshot is None:
            run.snapshot = out.snapshot  # the first real "before" wins over retries
        if out.result is not None:
            run.result = out.result
        run.finished_at = _now()
        ok = out.status is not RunStatus.FAILED
        record(
            self.session, run.tenant_id, actor=actor,
            event_type=EventType.ACTION_EXECUTED if ok else EventType.ACTION_FAILED,
            target=f"action_run:{run.id}",
            payload={"action": run.action, "params": run.params, "server": str(run.server_id),
                     "status": run.status.value, "stage": stage, "error": run.error,
                     "attempt": run.attempts, "dry_run": run.dry_run},
        )  # fmt: skip
        if run.undo_of is not None and out.status in (RunStatus.DONE, RunStatus.NOOP):
            original = _load(self.session, ActionRun, run.tenant_id, run.undo_of)
            if original is not None and original.status in (RunStatus.DONE, RunStatus.PARTIAL):
                original.status = RunStatus.UNDONE
                record(
                    self.session, run.tenant_id, actor=actor, event_type=EventType.ACTION_UNDONE,
                    target=f"action_run:{original.id}",
                    payload={"undo_run": str(run.id), "action": original.action},
                )  # fmt: skip
        self.session.flush()
        self.commit()
        return run
