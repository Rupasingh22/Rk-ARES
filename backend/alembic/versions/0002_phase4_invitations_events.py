"""Phase 4 schema: tenant_invitations and security_events.

Revision ID: 0002_phase4_invitations_events
Revises: 0001_phase3_auth_rbac_audit
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0002_phase4_invitations_events"
down_revision: str | None = "0001_phase3_auth_rbac_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "tenant_invitations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("email_restriction", sa.String(length=255), nullable=True),
        sa.Column("default_role_name", sa.String(length=80), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("is_revoked", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index("ix_tenant_invitations_tenant_id", "tenant_invitations", ["tenant_id"], unique=False)
    op.create_index("ix_tenant_invitations_token_hash", "tenant_invitations", ["token_hash"], unique=True)
    op.create_index("ix_tenant_invitations_tenant_exp", "tenant_invitations", ["tenant_id", "expires_at"], unique=False)

    op.create_table(
        "security_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("event_id", sa.String(length=120), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("source", sa.String(length=80), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("event_category", sa.String(length=64), nullable=False),
        sa.Column("event_type", sa.String(length=80), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingestion_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("hostname", sa.String(length=120), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("destination_ip", sa.String(length=64), nullable=True),
        sa.Column("username", sa.String(length=120), nullable=True),
        sa.Column("asset_reference", sa.String(length=160), nullable=True),
        sa.Column("raw_payload", sa.JSON(), nullable=False),
        sa.Column("normalized_payload", sa.JSON(), nullable=False),
        sa.Column("correlation_id", sa.String(length=128), nullable=False),
        sa.Column("processing_status", sa.String(length=32), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("dedup_hash", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "dedup_hash", name="uq_security_events_tenant_dedup"),
        sa.UniqueConstraint("tenant_id", "event_id", name="uq_security_events_tenant_event_id"),
    )
    op.create_index("ix_security_events_event_id", "security_events", ["event_id"], unique=False)
    op.create_index("ix_security_events_tenant_id", "security_events", ["tenant_id"], unique=False)
    op.create_index("ix_security_events_tenant_ts", "security_events", ["tenant_id", "event_timestamp"], unique=False)
    op.create_index("ix_security_events_tenant_sev", "security_events", ["tenant_id", "severity"], unique=False)
    op.create_index("ix_security_events_tenant_cat", "security_events", ["tenant_id", "event_category"], unique=False)
    op.create_index("ix_security_events_tenant_src", "security_events", ["tenant_id", "source"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_security_events_tenant_src", table_name="security_events")
    op.drop_index("ix_security_events_tenant_cat", table_name="security_events")
    op.drop_index("ix_security_events_tenant_sev", table_name="security_events")
    op.drop_index("ix_security_events_tenant_ts", table_name="security_events")
    op.drop_index("ix_security_events_tenant_id", table_name="security_events")
    op.drop_index("ix_security_events_event_id", table_name="security_events")
    op.drop_table("security_events")

    op.drop_index("ix_tenant_invitations_tenant_exp", table_name="tenant_invitations")
    op.drop_index("ix_tenant_invitations_token_hash", table_name="tenant_invitations")
    op.drop_index("ix_tenant_invitations_tenant_id", table_name="tenant_invitations")
    op.drop_table("tenant_invitations")
