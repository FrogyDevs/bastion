"""triage result on incidents

Revision ID: 0009
Revises: 0008
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("incidents", sa.Column("triage", postgresql.JSONB(), nullable=True))
    op.add_column("incidents", sa.Column("triaged_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_incidents_untriaged",
        "incidents",
        ["tenant_id"],
        postgresql_where=sa.text("triaged_at IS NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_incidents_untriaged", table_name="incidents")
    op.drop_column("incidents", "triaged_at")
    op.drop_column("incidents", "triage")
