"""enrichment: server context, alert and incident enrichment

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

JSONB = postgresql.JSONB()


def upgrade() -> None:
    op.add_column("servers", sa.Column("role", sa.String(32), nullable=True))
    op.add_column(
        "servers",
        sa.Column("criticality", sa.String(16), server_default=sa.text("'normal'"), nullable=False),
    )
    for name in ("maintenance_windows", "admin_networks"):
        op.add_column(
            "servers", sa.Column(name, JSONB, server_default=sa.text("'[]'::jsonb"), nullable=False)
        )
    op.add_column(
        "alerts",
        sa.Column("enrichment", JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
    )
    op.add_column("alerts", sa.Column("enriched_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_alerts_unenriched",
        "alerts",
        ["tenant_id"],
        postgresql_where=sa.text("enriched_at IS NULL"),
    )
    op.add_column(
        "incidents",
        sa.Column("enrichment", JSONB, server_default=sa.text("'{}'::jsonb"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("incidents", "enrichment")
    op.drop_index("ix_alerts_unenriched", table_name="alerts")
    op.drop_column("alerts", "enriched_at")
    op.drop_column("alerts", "enrichment")
    for name in ("admin_networks", "maintenance_windows", "criticality", "role"):
        op.drop_column("servers", name)
