"""normalized events

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-29

`bastion_app` gets table and sequence access through the default privileges
set in 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.add_column(
        "raw_events",
        sa.Column("normalized", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.create_index(
        "ix_raw_events_pending",
        "raw_events",
        ["id"],
        postgresql_where=sa.text("NOT normalized"),
    )
    op.create_table(
        "events",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey("tenants.id", ondelete="RESTRICT", name="fk_events_tenant_id_tenants"),
            nullable=False,
        ),
        sa.Column(
            "server_id",
            UUID,
            sa.ForeignKey("servers.id", ondelete="RESTRICT", name="fk_events_server_id_servers"),
            nullable=False,
        ),
        sa.Column("event_key", sa.String(64), nullable=False),
        sa.Column("schema_version", sa.SmallInteger(), nullable=False),
        sa.Column("time", TS, nullable=False),
        sa.Column("received_at", TS, nullable=False),
        sa.Column("source", sa.String(32), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("actor_user", sa.String(64), nullable=True),
        sa.Column("actor_uid", sa.BigInteger(), nullable=True),
        sa.Column("actor_process", sa.String(256), nullable=True),
        sa.Column("src_ip", postgresql.INET(), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("target_user", sa.String(64), nullable=True),
        sa.Column("target_uid", sa.BigInteger(), nullable=True),
        sa.Column("target_group", sa.String(64), nullable=True),
        sa.Column("target_file", sa.String(1024), nullable=True),
        sa.Column("target_unit", sa.String(256), nullable=True),
        sa.Column("target_package", sa.String(256), nullable=True),
        sa.Column("dst_ip", postgresql.INET(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("command", sa.Text(), nullable=True),
        sa.Column("src_country", sa.String(2), nullable=True),
        sa.Column("src_asn", sa.BigInteger(), nullable=True),
        sa.Column(
            "details", postgresql.JSONB(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("raw_refs", postgresql.ARRAY(sa.BigInteger()), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_events"),
        sa.UniqueConstraint("tenant_id", "event_key", name="uq_events_tenant_id_event_key"),
    )
    op.create_index("ix_events_tenant_id", "events", ["tenant_id"])
    op.create_index("ix_events_tenant_time", "events", ["tenant_id", "time"])
    op.create_index("ix_events_tenant_type_time", "events", ["tenant_id", "type", "time"])
    op.create_index("ix_events_tenant_src_ip", "events", ["tenant_id", "src_ip"])
    op.create_index("ix_events_tenant_actor_user", "events", ["tenant_id", "actor_user"])


def downgrade() -> None:
    for name in (
        "ix_events_tenant_actor_user",
        "ix_events_tenant_src_ip",
        "ix_events_tenant_type_time",
        "ix_events_tenant_time",
        "ix_events_tenant_id",
    ):
        op.drop_index(name, table_name="events")
    op.drop_table("events")
    op.drop_index("ix_raw_events_pending", table_name="raw_events")
    op.drop_column("raw_events", "normalized")
