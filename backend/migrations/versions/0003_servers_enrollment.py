"""servers, enrollment tokens and the internal CA

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-29

The app role `bastion_app` gets access to these tables through the default
privileges set in 0002.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)


def _id() -> sa.Column[object]:
    return sa.Column("id", UUID, nullable=False, server_default=sa.text("gen_random_uuid()"))


def _timestamps() -> list[sa.Column[object]]:
    return [
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
    ]


def upgrade() -> None:
    op.create_table(
        "pki_authorities",
        _id(),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("cert_pem", sa.Text(), nullable=False),
        sa.Column("key_encrypted", sa.Text(), nullable=False),
        sa.Column("fingerprint_sha256", sa.String(64), nullable=False),
        sa.Column("not_after", TS, nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_pki_authorities"),
        sa.UniqueConstraint("name", name="uq_pki_authorities_name"),
    )

    status = postgresql.ENUM(
        "pending", "active", "silent", "revoked", name="server_status", create_type=False
    )
    status.create(op.get_bind(), checkfirst=True)

    op.create_table(
        "servers",
        _id(),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey("tenants.id", ondelete="RESTRICT", name="fk_servers_tenant_id_tenants"),
            nullable=False,
        ),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("status", status, nullable=False),
        sa.Column("reported_hostname", sa.String(255), nullable=True),
        sa.Column("reported_os", sa.String(255), nullable=True),
        sa.Column("cert_serial", sa.String(64), nullable=True),
        sa.Column("cert_fingerprint_sha256", sa.String(64), nullable=True),
        sa.Column("cert_not_after", TS, nullable=True),
        sa.Column("enrolled_at", TS, nullable=True),
        sa.Column("revoked_at", TS, nullable=True),
        sa.Column("last_seen_at", TS, nullable=True),
        sa.Column("silence_threshold_s", sa.Integer(), nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_servers"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_servers_tenant_id_name"),
        sa.UniqueConstraint("cert_serial", name="uq_servers_cert_serial"),
    )
    op.create_index("ix_servers_tenant_id", "servers", ["tenant_id"])

    op.create_table(
        "enrollment_tokens",
        _id(),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey(
                "tenants.id", ondelete="RESTRICT", name="fk_enrollment_tokens_tenant_id_tenants"
            ),
            nullable=False,
        ),
        sa.Column(
            "server_id",
            UUID,
            sa.ForeignKey(
                "servers.id", ondelete="CASCADE", name="fk_enrollment_tokens_server_id_servers"
            ),
            nullable=False,
        ),
        sa.Column("token_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", TS, nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("used_at", TS, nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_enrollment_tokens"),
        sa.UniqueConstraint("token_sha256", name="uq_enrollment_tokens_token_sha256"),
    )
    op.create_index("ix_enrollment_tokens_tenant_id", "enrollment_tokens", ["tenant_id"])
    op.create_index("ix_enrollment_tokens_server_id", "enrollment_tokens", ["server_id"])


def downgrade() -> None:
    op.drop_index("ix_enrollment_tokens_server_id", table_name="enrollment_tokens")
    op.drop_index("ix_enrollment_tokens_tenant_id", table_name="enrollment_tokens")
    op.drop_table("enrollment_tokens")
    op.drop_index("ix_servers_tenant_id", table_name="servers")
    op.drop_table("servers")
    postgresql.ENUM(name="server_status").drop(op.get_bind(), checkfirst=True)
    op.drop_table("pki_authorities")
