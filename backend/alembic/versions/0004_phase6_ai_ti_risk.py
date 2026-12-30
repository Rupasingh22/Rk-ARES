"""Phase 6 schema: threat_indicators, alert/event matches, risk_scores, risk_score_history, ai_analyses.

Revision ID: 0004_phase6_ai_ti_risk
Revises: 0003_phase5_detection_alerts
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0004_phase6_ai_ti_risk"
down_revision: str | None = "0003_phase5_detection_alerts"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("indicator_type", sa.String(length=24), nullable=False),
        sa.Column("value", sa.String(length=512), nullable=False),
        sa.Column("threat_category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=120), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "indicator_type", "value", name="uq_ti_tenant_type_value"),
    )
    op.create_index("ix_threat_indicators_tenant_id", "threat_indicators", ["tenant_id"], unique=False)
    op.create_index("ix_ti_tenant_active", "threat_indicators", ["tenant_id", "is_active"], unique=False)
    op.create_index("ix_ti_tenant_type", "threat_indicators", ["tenant_id", "indicator_type"], unique=False)
    op.create_index("ix_ti_tenant_sev", "threat_indicators", ["tenant_id", "severity"], unique=False)
    op.create_index("ix_ti_tenant_value", "threat_indicators", ["tenant_id", "value"], unique=False)

    op.create_table(
        "alert_indicator_matches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("indicator_id", sa.String(length=36), nullable=False),
        sa.Column("matched_field", sa.String(length=64), nullable=False),
        sa.Column("matched_value", sa.String(length=512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["indicator_id"], ["threat_indicators.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("alert_id", "indicator_id", name="uq_alert_ti_match_pair"),
    )
    op.create_index("ix_alert_indicator_matches_tenant_id", "alert_indicator_matches", ["tenant_id"], unique=False)
    op.create_index("ix_alert_ti_tenant_alert", "alert_indicator_matches", ["tenant_id", "alert_id"], unique=False)
    op.create_index("ix_alert_ti_tenant_ind", "alert_indicator_matches", ["tenant_id", "indicator_id"], unique=False)

    op.create_table(
        "event_indicator_matches",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("security_event_id", sa.String(length=36), nullable=False),
        sa.Column("indicator_id", sa.String(length=36), nullable=False),
        sa.Column("matched_field", sa.String(length=64), nullable=False),
        sa.Column("matched_value", sa.String(length=512), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["indicator_id"], ["threat_indicators.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["security_event_id"], ["security_events.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("security_event_id", "indicator_id", name="uq_event_ti_match_pair"),
    )
    op.create_index("ix_event_indicator_matches_tenant_id", "event_indicator_matches", ["tenant_id"], unique=False)
    op.create_index("ix_event_ti_tenant_evt", "event_indicator_matches", ["tenant_id", "security_event_id"], unique=False)
    op.create_index("ix_event_ti_tenant_ind", "event_indicator_matches", ["tenant_id", "indicator_id"], unique=False)

    op.create_table(
        "risk_scores",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=24), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("ti_match_count", sa.Integer(), nullable=False),
        sa.Column("ai_confidence_score", sa.Integer(), nullable=True),
        sa.Column("calculated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "alert_id", name="uq_risk_scores_tenant_alert"),
    )
    op.create_index("ix_risk_scores_tenant_id", "risk_scores", ["tenant_id"], unique=False)
    op.create_index("ix_risk_scores_tenant_level", "risk_scores", ["tenant_id", "risk_level"], unique=False)
    op.create_index("ix_risk_scores_tenant_score", "risk_scores", ["tenant_id", "score"], unique=False)

    op.create_table(
        "risk_score_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("risk_level", sa.String(length=24), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("reason", sa.String(length=160), nullable=False),
        sa.Column("triggered_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("calculated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_risk_score_history_tenant_id", "risk_score_history", ["tenant_id"], unique=False)
    op.create_index("ix_risk_history_tenant_alert_ts", "risk_score_history", ["tenant_id", "alert_id", "calculated_at"], unique=False)

    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=120), nullable=False),
        sa.Column("threat_summary", sa.Text(), nullable=False),
        sa.Column("threat_category", sa.String(length=80), nullable=False),
        sa.Column("risk_assessment", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Integer(), nullable=True),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("potential_attack_techniques", sa.JSON(), nullable=False),
        sa.Column("missing_evidence", sa.JSON(), nullable=False),
        sa.Column("recommended_investigation_steps", sa.JSON(), nullable=False),
        sa.Column("recommended_remediation_actions", sa.JSON(), nullable=False),
        sa.Column("uncertainties", sa.JSON(), nullable=False),
        sa.Column("raw_error", sa.String(length=255), nullable=False),
        sa.Column("review_status", sa.String(length=32), nullable=False),
        sa.Column("reviewed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("redaction_count", sa.Integer(), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("requested_by_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_analyses_tenant_id", "ai_analyses", ["tenant_id"], unique=False)
    op.create_index("ix_ai_analyses_tenant_alert_ts", "ai_analyses", ["tenant_id", "alert_id", "created_at"], unique=False)
    op.create_index("ix_ai_analyses_tenant_status", "ai_analyses", ["tenant_id", "status"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_ai_analyses_tenant_status", table_name="ai_analyses")
    op.drop_index("ix_ai_analyses_tenant_alert_ts", table_name="ai_analyses")
    op.drop_index("ix_ai_analyses_tenant_id", table_name="ai_analyses")
    op.drop_table("ai_analyses")

    op.drop_index("ix_risk_history_tenant_alert_ts", table_name="risk_score_history")
    op.drop_index("ix_risk_score_history_tenant_id", table_name="risk_score_history")
    op.drop_table("risk_score_history")

    op.drop_index("ix_risk_scores_tenant_score", table_name="risk_scores")
    op.drop_index("ix_risk_scores_tenant_level", table_name="risk_scores")
    op.drop_index("ix_risk_scores_tenant_id", table_name="risk_scores")
    op.drop_table("risk_scores")

    op.drop_index("ix_event_ti_tenant_ind", table_name="event_indicator_matches")
    op.drop_index("ix_event_ti_tenant_evt", table_name="event_indicator_matches")
    op.drop_index("ix_event_indicator_matches_tenant_id", table_name="event_indicator_matches")
    op.drop_table("event_indicator_matches")

    op.drop_index("ix_alert_ti_tenant_ind", table_name="alert_indicator_matches")
    op.drop_index("ix_alert_ti_tenant_alert", table_name="alert_indicator_matches")
    op.drop_index("ix_alert_indicator_matches_tenant_id", table_name="alert_indicator_matches")
    op.drop_table("alert_indicator_matches")

    op.drop_index("ix_ti_tenant_value", table_name="threat_indicators")
    op.drop_index("ix_ti_tenant_sev", table_name="threat_indicators")
    op.drop_index("ix_ti_tenant_type", table_name="threat_indicators")
    op.drop_index("ix_ti_tenant_active", table_name="threat_indicators")
    op.drop_index("ix_threat_indicators_tenant_id", table_name="threat_indicators")
    op.drop_table("threat_indicators")
