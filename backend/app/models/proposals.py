"""Action proposals and their approval state (WP-20)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, Enum, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TenantScoped, TimestampMixin


class ProposalStatus(enum.StrEnum):
    PROPOSED = "proposed"
    PENDING_SECOND = "pending_second"  # one admin approved, a second one is required
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    DONE = "done"
    FAILED = "failed"
    UNDONE = "undone"
    EXPIRED = "expired"
    SUPERSEDED = "superseded"  # the incident changed and the plan no longer has it


OPEN_PROPOSALS = (ProposalStatus.PROPOSED, ProposalStatus.PENDING_SECOND, ProposalStatus.APPROVED,
                  ProposalStatus.FAILED)  # fmt: skip
_OPEN = "status IN ('proposed', 'pending_second', 'approved', 'failed')"
_ACTIVE = "status IN ('proposed', 'pending_second', 'approved', 'executing', 'failed')"


class ActionProposal(IdMixin, TimestampMixin, TenantScoped, Base):
    __tablename__ = "action_proposals"
    __table_args__ = (
        Index("ix_action_proposals_incident", "tenant_id", "incident_id"),
        Index("ix_action_proposals_open_expiry", "expires_at",
              postgresql_where=text(_OPEN)),
        # One live proposal per action, server and parameters on an incident.
        Index("uq_action_proposals_live", "incident_id", "key", unique=True,
              postgresql_where=text(_ACTIVE)),
    )  # fmt: skip

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"))
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("servers.id", ondelete="RESTRICT"))
    action: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict[str, Any]] = mapped_column(JSONB)
    key: Mapped[str] = mapped_column(String(64))  # sha256 of action, server and params
    playbook: Mapped[str | None] = mapped_column(String(40))
    alert_id: Mapped[int | None] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(20), default="rules")
    status: Mapped[ProposalStatus] = mapped_column(
        Enum(
            ProposalStatus, name="proposal_status", values_callable=lambda e: [m.value for m in e]
        ),
        default=ProposalStatus.PROPOSED,
    )
    decision: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # last policy decision
    needs_confirmation: Mapped[bool] = mapped_column(Boolean, default=False)
    needs_second: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[datetime]
    first_approver_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    first_approved_at: Mapped[datetime | None]
    approver_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime | None]
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    rejected_by_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime | None]
    note: Mapped[str | None] = mapped_column(Text)
    run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("action_runs.id", ondelete="RESTRICT")
    )
    undo_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("action_runs.id", ondelete="RESTRICT")
    )
