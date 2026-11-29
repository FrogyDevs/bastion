"""raw_events

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29

`bastion_app` gets table and sequence access through the default privileges
set in 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    status = postgresql.ENUM("parsed", "unknown", "error", name="parse_status", create_type=False)
    status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "raw_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey(
                "tenants.id", ondelete="RESTRICT", name="fk_raw_events_tenant_id_tenants"
            ),
            nullable=False,
        ),
        sa.Column(
            "server_id",
            UUID,
            sa.ForeignKey(
                "servers.id", ondelete="RESTRICT", name="fk_raw_events_server_id_servers"
            ),
            nullable=False,
        ),
        sa.Column("received_at", TS, nullable=False),
        sa.Column("event_time", TS, nullable=True),
        sa.Column("facility", sa.SmallInteger(), nullable=False),
        sa.Column("severity", sa.SmallInteger(), nullable=False),
        sa.Column("syslog_format", sa.String(16), nullable=False),
        sa.Column("reported_hostname", sa.String(255), nullable=True),
        sa.Column("program", sa.String(48), nullable=True),
        sa.Column("procid", sa.String(128), nullable=True),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("parse_status", status, nullable=False),
        sa.Column("parser", sa.String(32), nullable=True),
        sa.Column("action", sa.String(64), nullable=True),
        sa.Column(
            "fields",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("dedup_key", sa.String(64), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_raw_events"),
        sa.UniqueConstraint(
            "tenant_id",
            "server_id",
            "dedup_key",
            name="uq_raw_events_tenant_id_server_id_dedup_key",
        ),
    )
    op.create_index("ix_raw_events_tenant_id", "raw_events", ["tenant_id"])
    op.create_index("ix_raw_events_tenant_received", "raw_events", ["tenant_id", "received_at"])
    op.create_index(
        "ix_raw_events_server_received", "raw_events", ["tenant_id", "server_id", "received_at"]
    )
    op.create_index(
        "ix_raw_events_not_parsed",
        "raw_events",
        ["tenant_id", "program"],
        postgresql_where=sa.text("parse_status <> 'parsed'"),
    )


def downgrade() -> None:
    op.drop_index("ix_raw_events_not_parsed", table_name="raw_events")
    op.drop_index("ix_raw_events_server_received", table_name="raw_events")
    op.drop_index("ix_raw_events_tenant_received", table_name="raw_events")
    op.drop_index("ix_raw_events_tenant_id", table_name="raw_events")
    op.drop_table("raw_events")
    postgresql.ENUM(name="parse_status").drop(op.get_bind(), checkfirst=True)
