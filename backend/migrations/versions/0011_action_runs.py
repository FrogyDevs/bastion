"""SSH access per server and executed response actions (WP-19)

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)
STATUSES = ("approved", "running", "done", "noop", "dry_run", "partial", "failed", "undone")


def upgrade() -> None:
    op.add_column("servers", sa.Column("ssh_host", sa.String(255), nullable=True))
    op.add_column(
        "servers", sa.Column("ssh_port", sa.Integer(), server_default=sa.text("22"), nullable=False)
    )
    op.add_column("servers", sa.Column("ssh_host_key", sa.Text(), nullable=True))

    status = postgresql.ENUM(*STATUSES, name="action_run_status", create_type=False)
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "action_runs",
        sa.Column("id", UUID, server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey(
                "tenants.id", ondelete="RESTRICT", name="fk_action_runs_tenant_id_tenants"
            ),
            nullable=False,
        ),
        sa.Column(
            "incident_id",
            UUID,
            sa.ForeignKey("incidents.id", ondelete="RESTRICT", name="fk_action_runs_incident_id"),
            nullable=False,
        ),
        sa.Column(
            "server_id",
            UUID,
            sa.ForeignKey("servers.id", ondelete="RESTRICT", name="fk_action_runs_server_id"),
            nullable=False,
        ),
        sa.Column("action", sa.String(40), nullable=False),
        sa.Column("params", postgresql.JSONB(), nullable=False),
        sa.Column("status", status, server_default=sa.text("'approved'"), nullable=False),
        sa.Column("approved_by", sa.String(200), nullable=False),
        sa.Column("approved_at", TS, nullable=False),
        sa.Column("confirmed", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "undo_of",
            UUID,
            sa.ForeignKey("action_runs.id", ondelete="RESTRICT", name="fk_action_runs_undo_of"),
            nullable=True,
        ),
        sa.Column("snapshot", postgresql.JSONB(), nullable=True),
        sa.Column("result", postgresql.JSONB(), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("started_at", TS, nullable=True),
        sa.Column("finished_at", TS, nullable=True),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_action_runs"),
    )
    op.create_index("ix_action_runs_tenant_id", "action_runs", ["tenant_id"])
    op.create_index("ix_action_runs_incident", "action_runs", ["tenant_id", "incident_id"])
    # At most one undo per action run.
    op.create_index(
        "uq_action_runs_undo_of", "action_runs", ["undo_of"], unique=True,
        postgresql_where=sa.text("undo_of IS NOT NULL"),
    )  # fmt: skip


def downgrade() -> None:
    op.drop_index("uq_action_runs_undo_of", table_name="action_runs")
    op.drop_index("ix_action_runs_incident", table_name="action_runs")
    op.drop_index("ix_action_runs_tenant_id", table_name="action_runs")
    op.drop_table("action_runs")
    postgresql.ENUM(name="action_run_status").drop(op.get_bind(), checkfirst=True)
    op.drop_column("servers", "ssh_host_key")
    op.drop_column("servers", "ssh_port")
    op.drop_column("servers", "ssh_host")
