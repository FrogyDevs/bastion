"""action proposals and the approval state machine (WP-20)

Revision ID: 0012
Revises: 0011
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)
LIVE = "status IN ('proposed', 'pending_second', 'approved', 'executing', 'failed')"
STATUSES = ("proposed", "pending_second", "approved", "rejected", "executing", "done", "failed",
            "undone", "expired", "superseded")  # fmt: skip


def _fk(column: str, table: str, *, nullable: bool = True) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        column,
        UUID,
        sa.ForeignKey(f"{table}.id", ondelete="RESTRICT", name=f"fk_action_proposals_{column}"),
        nullable=nullable,
    )


def upgrade() -> None:
    status = postgresql.ENUM(*STATUSES, name="proposal_status", create_type=False)
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "action_proposals",
        sa.Column("id", UUID, server_default=sa.text("gen_random_uuid()"), nullable=False),
        _fk("tenant_id", "tenants", nullable=False),
        _fk("incident_id", "incidents", nullable=False),
        _fk("server_id", "servers", nullable=False),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("params", postgresql.JSONB(), nullable=False),
        sa.Column("key", sa.String(64), nullable=False),
        sa.Column("playbook", sa.String(40), nullable=True),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("status", status, nullable=False),
        sa.Column("decision", postgresql.JSONB(), nullable=True),
        sa.Column("needs_confirmation", sa.Boolean(), nullable=False),
        sa.Column("needs_second", sa.Boolean(), nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        _fk("first_approver_id", "users"),
        sa.Column("first_approved_at", TS, nullable=True),
        _fk("approver_id", "users"),
        sa.Column("approved_at", TS, nullable=True),
        sa.Column("confirmed", sa.Boolean(), nullable=False),
        _fk("rejected_by_id", "users"),
        sa.Column("decided_at", TS, nullable=True),
        sa.Column("note", sa.Text(), nullable=True),
        _fk("run_id", "action_runs"),
        _fk("undo_run_id", "action_runs"),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_action_proposals"),
    )
    op.create_index("ix_action_proposals_tenant_id", "action_proposals", ["tenant_id"])
    op.create_index(
        "ix_action_proposals_incident", "action_proposals", ["tenant_id", "incident_id"]
    )
    op.create_index(
        "ix_action_proposals_open_expiry", "action_proposals", ["expires_at"],
        postgresql_where=sa.text("status IN ('proposed', 'pending_second', 'approved', 'failed')"),
    )  # fmt: skip
    op.create_index(
        "uq_action_proposals_live", "action_proposals", ["incident_id", "key"], unique=True,
        postgresql_where=sa.text(LIVE),
    )  # fmt: skip


def downgrade() -> None:
    for name in ("uq_action_proposals_live", "ix_action_proposals_open_expiry",
                 "ix_action_proposals_incident", "ix_action_proposals_tenant_id"):  # fmt: skip
        op.drop_index(name, table_name="action_proposals")
    op.drop_table("action_proposals")
    postgresql.ENUM(name="proposal_status").drop(op.get_bind(), checkfirst=True)
