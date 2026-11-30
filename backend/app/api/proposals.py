"""The approval workflow over HTTP. Decisions need an admin (and a CSRF token);
the rules themselves live in app.respond.approvals."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from app import queries
from app.api.deps import Admin, Auth, DbSession, ExecutorDep
from app.api.schemas import DecisionIn, ProposalOut, ProposalResultOut, RunOut
from app.models import OPEN_PROPOSALS, ActionProposal, ProposalStatus
from app.respond import approvals

router = APIRouter(prefix="/proposals", tags=["proposals"])


def _result(session: DbSession, p: ActionProposal) -> ProposalResultOut:
    runs = approvals.proposal_runs(session, p)
    return ProposalResultOut(proposal=ProposalOut.of(p), runs=[RunOut.of(r) for r in runs])


@router.get("", response_model=list[ProposalOut])
def list_proposals(auth: Auth, session: DbSession, incident_id: uuid.UUID | None = None,
                   status: Annotated[list[ProposalStatus] | None, Query()] = None,
                   open_only: bool = False,
                   limit: Annotated[int, Query(ge=1, le=queries.MAX_LIMIT)] = 100,
                   ) -> list[ProposalOut]:  # fmt: skip
    statuses = OPEN_PROPOSALS if open_only else status
    rows = approvals.list_proposals(session, auth.user.tenant_id, incident_id=incident_id,
                                    statuses=statuses, limit=limit)  # fmt: skip
    return [ProposalOut.of(p) for p in rows]


@router.get("/{proposal_id}", response_model=ProposalResultOut)
def get_proposal(proposal_id: uuid.UUID, auth: Auth, session: DbSession) -> ProposalResultOut:
    p = approvals.get_proposal(session, auth.user.tenant_id, proposal_id, lock=False)
    return _result(session, p)


@router.post("/{proposal_id}/approve", response_model=ProposalResultOut)
def approve(proposal_id: uuid.UUID, body: DecisionIn, auth: Admin, session: DbSession,
            executor: ExecutorDep) -> ProposalResultOut:  # fmt: skip
    t, uid = auth.user.tenant_id, auth.user.id
    p = approvals.approve(session, t, proposal_id, user_id=uid, confirmed=body.confirm,
                          note=body.note)  # fmt: skip
    if body.execute and p.status == ProposalStatus.APPROVED:
        p = approvals.execute(session, t, proposal_id, user_id=uid, executor=executor)
    return _result(session, p)


@router.post("/{proposal_id}/reject", response_model=ProposalResultOut)
def reject(proposal_id: uuid.UUID, body: DecisionIn, auth: Admin,
           session: DbSession) -> ProposalResultOut:  # fmt: skip
    p = approvals.reject(session, auth.user.tenant_id, proposal_id, user_id=auth.user.id,
                         note=body.note)  # fmt: skip
    return _result(session, p)


@router.post("/{proposal_id}/execute", response_model=ProposalResultOut)
def execute(proposal_id: uuid.UUID, auth: Admin, session: DbSession,
            executor: ExecutorDep) -> ProposalResultOut:  # fmt: skip
    p = approvals.execute(session, auth.user.tenant_id, proposal_id, user_id=auth.user.id,
                          executor=executor)  # fmt: skip
    return _result(session, p)


@router.post("/{proposal_id}/undo", response_model=ProposalResultOut)
def undo(proposal_id: uuid.UUID, body: DecisionIn, auth: Admin, session: DbSession,
         executor: ExecutorDep) -> ProposalResultOut:  # fmt: skip
    p = approvals.undo(session, auth.user.tenant_id, proposal_id, user_id=auth.user.id,
                       executor=executor, confirmed=body.confirm)  # fmt: skip
    return _result(session, p)
