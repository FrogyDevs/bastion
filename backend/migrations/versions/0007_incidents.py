"""incidents

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-29

`bastion_app` gets table access through the default privileges set in 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    severity = postgresql.ENUM(name="alert_severity", create_type=False)
    status = postgresql.ENUM(
        "new", "investigating", "resolved", "false_positive", name="incident_status",
        create_type=False,
    )  # fmt: skip
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "incidents",
        sa.Column("id", UUID, server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey("tenants.id", ondelete="RESTRICT", name="fk_incidents_tenant_id_tenants"),
            nullable=False,
        ),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("severity", severity, nullable=False),
        sa.Column("base_severity", severity, nullable=False),
        sa.Column("status", status, server_default=sa.text("'new'"), nullable=False),
        sa.Column("entities", postgresql.JSONB(), nullable=False),
        sa.Column("stages", postgresql.JSONB(), nullable=False),
        sa.Column("first_seen", TS, nullable=False),
        sa.Column("last_seen", TS, nullable=False),
        sa.Column("alert_count", sa.Integer(), nullable=False),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_incidents"),
    )
    op.create_index("ix_incidents_tenant_id", "incidents", ["tenant_id"])
    op.create_index("ix_incidents_tenant_status", "incidents", ["tenant_id", "status"])
    op.create_index("ix_incidents_tenant_last_seen", "incidents", ["tenant_id", "last_seen"])
    op.add_column("alerts", sa.Column("incident_id", UUID, nullable=True))
    op.create_foreign_key(
        "fk_alerts_incident_id_incidents", "alerts", "incidents", ["incident_id"], ["id"],
        ondelete="RESTRICT",
    )  # fmt: skip
    op.create_index("ix_alerts_incident_id", "alerts", ["incident_id"])
    # Grouping picks up alerts not yet in an incident.
    op.create_index(
        "ix_alerts_ungrouped", "alerts", ["tenant_id", "first_seen"],
        postgresql_where=sa.text("incident_id IS NULL"),
    )  # fmt: skip


def downgrade() -> None:
    op.drop_index("ix_alerts_ungrouped", table_name="alerts")
    op.drop_index("ix_alerts_incident_id", table_name="alerts")
    op.drop_constraint("fk_alerts_incident_id_incidents", "alerts", type_="foreignkey")
    op.drop_column("alerts", "incident_id")
    for name in ("ix_incidents_tenant_last_seen", "ix_incidents_tenant_status",
                 "ix_incidents_tenant_id"):  # fmt: skip
        op.drop_index(name, table_name="incidents")
    op.drop_table("incidents")
    postgresql.ENUM(name="incident_status").drop(op.get_bind(), checkfirst=True)
