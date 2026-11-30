"""Executed response actions (WP-19): one row per approved action and its outcome."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, Enum, ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TenantScoped, TimestampMixin


class RunStatus(enum.StrEnum):
    APPROVED = "approved"  # approved, not run yet (or waiting for a retry)
    RUNNING = "running"
    DONE = "done"  # the server changed as asked
    NOOP = "noop"  # the server was already in the asked state
    DRY_RUN = "dry_run"  # checked on the server, nothing changed
    PARTIAL = "partial"  # some steps ran; needs a look
    FAILED = "failed"  # nothing reliable happened; may be retried
    UNDONE = "undone"  # was done, then reverted by its undo action


FINISHED_OK = (RunStatus.DONE, RunStatus.NOOP)
RETRYABLE = (RunStatus.APPROVED, RunStatus.FAILED)


class ActionRun(IdMixin, TimestampMixin, TenantScoped, Base):
    __tablename__ = "action_runs"
    __table_args__ = (
        Index("ix_action_runs_incident", "tenant_id", "incident_id"),
        # At most one undo per action run.
        Index("uq_action_runs_undo_of", "undo_of", unique=True,
              postgresql_where=text("undo_of IS NOT NULL")),
    )  # fmt: skip

    incident_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"))
    server_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("servers.id", ondelete="RESTRICT"))
    action: Mapped[str] = mapped_column(String(40))
    params: Mapped[dict[str, Any]] = mapped_column(JSONB)
    status: Mapped[RunStatus] = mapped_column(
        Enum(RunStatus, name="action_run_status", values_callable=lambda e: [m.value for m in e]),
        default=RunStatus.APPROVED,
    )
    approved_by: Mapped[str] = mapped_column(String(200))
    approved_at: Mapped[datetime]
    confirmed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    dry_run: Mapped[bool | None] = mapped_column(Boolean)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default=text("0"))
    undo_of: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("action_runs.id", ondelete="RESTRICT")
    )
    snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # state before (redacted)
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)  # server's answer (redacted)
    error: Mapped[str | None] = mapped_column(Text)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
