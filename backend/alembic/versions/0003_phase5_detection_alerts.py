"""Phase 5 schema: detection_rules, detection_runs, security_alerts, alert_events, alert_notes, alert_history.

Revision ID: 0003_phase5_detection_alerts
Revises: 0002_phase4_invitations_events
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0003_phase5_detection_alerts"
down_revision: str | None = "0002_phase4_invitations_events"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "detection_rules",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("rule_type", sa.String(length=32), nullable=False),
        sa.Column("conditions", sa.JSON(), nullable=False),
        sa.Column("threshold_count", sa.Integer(), nullable=False),
        sa.Column("time_window_minutes", sa.Integer(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("mitre_tactic", sa.String(length=80), nullable=True),
        sa.Column("mitre_technique", sa.String(length=32), nullable=True),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("is_system", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_detection_rules_id_tenant"),
        sa.UniqueConstraint("tenant_id", "rule_code", name="uq_detection_rules_tenant_code"),
    )
    op.create_index("ix_detection_rules_tenant_id", "detection_rules", ["tenant_id"], unique=False)
    op.create_index("ix_detection_rules_rule_code", "detection_rules", ["rule_code"], unique=False)
    op.create_index("ix_detection_rules_tenant_enabled", "detection_rules", ["tenant_id", "is_enabled"], unique=False)
    op.create_index("ix_detection_rules_tenant_sev", "detection_rules", ["tenant_id", "severity"], unique=False)
    op.create_index("ix_detection_rules_tenant_cat", "detection_rules", ["tenant_id", "category"], unique=False)

    op.create_table(
        "detection_runs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=True),
        sa.Column("events_evaluated", sa.Integer(), nullable=False),
        sa.Column("rules_evaluated", sa.Integer(), nullable=False),
        sa.Column("alerts_created", sa.Integer(), nullable=False),
        sa.Column("alerts_deduplicated", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=True),
        sa.Column("triggered_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_detection_runs_tenant_id", "detection_runs", ["tenant_id"], unique=False)
    op.create_index("ix_detection_runs_tenant_started", "detection_runs", ["tenant_id", "started_at"], unique=False)

    op.create_table(
        "security_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("alert_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("rule_id", sa.String(length=36), nullable=True),
        sa.Column("rule_code", sa.String(length=64), nullable=True),
        sa.Column("rule_name", sa.String(length=160), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=80), nullable=True),
        sa.Column("source_ip", sa.String(length=64), nullable=True),
        sa.Column("hostname", sa.String(length=120), nullable=True),
        sa.Column("username", sa.String(length=120), nullable=True),
        sa.Column("asset_reference", sa.String(length=160), nullable=True),
        sa.Column("mitre_technique", sa.String(length=32), nullable=True),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("dedup_key", sa.String(length=64), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("assigned_to_email", sa.String(length=255), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "alert_code", name="uq_security_alerts_tenant_code"),
    )
    op.create_index("ix_security_alerts_alert_code", "security_alerts", ["alert_code"], unique=False)
    op.create_index("ix_security_alerts_tenant_id", "security_alerts", ["tenant_id"], unique=False)
    op.create_index("ix_security_alerts_tenant_status", "security_alerts", ["tenant_id", "status"], unique=False)
    op.create_index("ix_security_alerts_tenant_sev", "security_alerts", ["tenant_id", "severity"], unique=False)
    op.create_index("ix_security_alerts_tenant_detected", "security_alerts", ["tenant_id", "detected_at"], unique=False)
    op.create_index("ix_security_alerts_tenant_dedup", "security_alerts", ["tenant_id", "dedup_key"], unique=False)
    op.create_index("ix_security_alerts_tenant_assignee", "security_alerts", ["tenant_id", "assigned_to_user_id"], unique=False)

    op.create_table(
        "alert_events",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("security_event_id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["security_event_id"], ["security_events.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("alert_id", "security_event_id", name="uq_alert_events_pair"),
    )
    op.create_index("ix_alert_events_tenant_id", "alert_events", ["tenant_id"], unique=False)
    op.create_index("ix_alert_events_tenant_alert", "alert_events", ["tenant_id", "alert_id"], unique=False)

    op.create_table(
        "alert_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("author_name", sa.String(length=120), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_notes_tenant_id", "alert_notes", ["tenant_id"], unique=False)
    op.create_index("ix_alert_notes_tenant_alert_ts", "alert_notes", ["tenant_id", "alert_id", "created_at"], unique=False)

    op.create_table(
        "alert_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("from_value", sa.String(length=160), nullable=True),
        sa.Column("to_value", sa.String(length=160), nullable=True),
        sa.Column("detail", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_history_tenant_id", "alert_history", ["tenant_id"], unique=False)
    op.create_index("ix_alert_history_tenant_alert_ts", "alert_history", ["tenant_id", "alert_id", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_alert_history_tenant_alert_ts", table_name="alert_history")
    op.drop_index("ix_alert_history_tenant_id", table_name="alert_history")
    op.drop_table("alert_history")

    op.drop_index("ix_alert_notes_tenant_alert_ts", table_name="alert_notes")
    op.drop_index("ix_alert_notes_tenant_id", table_name="alert_notes")
    op.drop_table("alert_notes")

    op.drop_index("ix_alert_events_tenant_alert", table_name="alert_events")
    op.drop_index("ix_alert_events_tenant_id", table_name="alert_events")
    op.drop_table("alert_events")

    op.drop_index("ix_security_alerts_tenant_assignee", table_name="security_alerts")
    op.drop_index("ix_security_alerts_tenant_dedup", table_name="security_alerts")
    op.drop_index("ix_security_alerts_tenant_detected", table_name="security_alerts")
    op.drop_index("ix_security_alerts_tenant_sev", table_name="security_alerts")
    op.drop_index("ix_security_alerts_tenant_status", table_name="security_alerts")
    op.drop_index("ix_security_alerts_tenant_id", table_name="security_alerts")
    op.drop_index("ix_security_alerts_alert_code", table_name="security_alerts")
    op.drop_table("security_alerts")

    op.drop_index("ix_detection_runs_tenant_started", table_name="detection_runs")
    op.drop_index("ix_detection_runs_tenant_id", table_name="detection_runs")
    op.drop_table("detection_runs")

    op.drop_index("ix_detection_rules_tenant_cat", table_name="detection_rules")
    op.drop_index("ix_detection_rules_tenant_sev", table_name="detection_rules")
    op.drop_index("ix_detection_rules_tenant_enabled", table_name="detection_rules")
    op.drop_index("ix_detection_rules_rule_code", table_name="detection_rules")
    op.drop_index("ix_detection_rules_tenant_id", table_name="detection_rules")
    op.drop_table("detection_rules")
