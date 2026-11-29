"""alerts

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-29

`bastion_app` gets table and sequence access through the default privileges
set in 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    severity = postgresql.ENUM(
        "low", "medium", "high", "critical", name="alert_severity", create_type=False
    )
    status = postgresql.ENUM("open", "closed", name="alert_status", create_type=False)
    severity.create(op.get_bind(), checkfirst=True)
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "alerts",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey("tenants.id", ondelete="RESTRICT", name="fk_alerts_tenant_id_tenants"),
            nullable=False,
        ),
        sa.Column("rule_id", sa.String(16), nullable=False),
        sa.Column("rule_version", sa.SmallInteger(), nullable=False),
        sa.Column("dedup_key", sa.String(256), nullable=False),
        sa.Column("severity", severity, nullable=False),
        sa.Column("status", status, server_default=sa.text("'open'"), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column(
            "server_id",
            UUID,
            sa.ForeignKey("servers.id", ondelete="RESTRICT", name="fk_alerts_server_id_servers"),
            nullable=True,
        ),
        sa.Column("first_seen", TS, nullable=False),
        sa.Column("last_seen", TS, nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("entities", postgresql.JSONB(), nullable=False),
        sa.Column("evidence_event_ids", postgresql.ARRAY(sa.BigInteger()), nullable=False),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_alerts"),
        sa.UniqueConstraint(
            "tenant_id", "rule_id", "dedup_key", name="uq_alerts_tenant_id_rule_id_dedup_key"
        ),
    )
    op.create_index("ix_alerts_tenant_id", "alerts", ["tenant_id"])
    op.create_index("ix_alerts_tenant_created", "alerts", ["tenant_id", "created_at"])
    op.create_index("ix_alerts_tenant_status", "alerts", ["tenant_id", "status"])
    # The detection engine selects events by type and receive time.
    op.create_index(
        "ix_events_tenant_type_received", "events", ["tenant_id", "type", "received_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_events_tenant_type_received", table_name="events")
    for name in ("ix_alerts_tenant_status", "ix_alerts_tenant_created", "ix_alerts_tenant_id"):
        op.drop_index(name, table_name="alerts")
    op.drop_table("alerts")
    postgresql.ENUM(name="alert_status").drop(op.get_bind(), checkfirst=True)
    postgresql.ENUM(name="alert_severity").drop(op.get_bind(), checkfirst=True)
