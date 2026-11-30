"""admin login: password, TOTP, lockout, sessions; incident feedback (WP-21)

Revision ID: 0013
Revises: 0012
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

UUID = postgresql.UUID(as_uuid=True)
TS = sa.DateTime(timezone=True)
USER_COLUMNS = (
    sa.Column("password_changed_at", TS, nullable=True),
    sa.Column("totp_secret", sa.Text(), nullable=True),
    sa.Column("totp_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    sa.Column("totp_last_step", sa.BigInteger(), nullable=True),
    sa.Column("failed_logins", sa.Integer(), server_default=sa.text("0"), nullable=False),
    sa.Column("locked_until", TS, nullable=True),
    sa.Column("last_login_at", TS, nullable=True),
)


def upgrade() -> None:
    for column in USER_COLUMNS:
        op.add_column("users", column.copy())
    op.add_column("incidents", sa.Column("feedback", postgresql.JSONB(), nullable=True))

    op.create_table(
        "user_sessions",
        sa.Column("id", UUID, server_default=sa.text("gen_random_uuid()"), nullable=False),
        sa.Column(
            "tenant_id",
            UUID,
            sa.ForeignKey(
                "tenants.id", ondelete="RESTRICT", name="fk_user_sessions_tenant_id_tenants"
            ),
            nullable=False,
        ),
        sa.Column(
            "user_id",
            UUID,
            sa.ForeignKey("users.id", ondelete="CASCADE", name="fk_user_sessions_user_id_users"),
            nullable=False,
        ),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("csrf_hash", sa.String(64), nullable=False),
        sa.Column("last_seen_at", TS, nullable=False),
        sa.Column("expires_at", TS, nullable=False),
        sa.Column("revoked_at", TS, nullable=True),
        sa.Column("ip", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(200), nullable=True),
        sa.Column("created_at", TS, server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", TS, server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_user_sessions"),
        sa.UniqueConstraint("token_hash", name="uq_user_sessions_token_hash"),
    )
    op.create_index("ix_user_sessions_tenant_id", "user_sessions", ["tenant_id"])
    op.create_index("ix_user_sessions_user_id", "user_sessions", ["user_id"])

    op.create_table(
        "login_failures",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("ip", sa.String(64), nullable=False),
        sa.Column("at", TS, nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_login_failures"),
    )
    op.create_index("ix_login_failures_ip_at", "login_failures", ["ip", "at"])


def downgrade() -> None:
    op.drop_index("ix_login_failures_ip_at", table_name="login_failures")
    op.drop_table("login_failures")
    op.drop_index("ix_user_sessions_user_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_tenant_id", table_name="user_sessions")
    op.drop_table("user_sessions")
    op.drop_column("incidents", "feedback")
    for column in reversed(USER_COLUMNS):
        op.drop_column("users", column.name)
