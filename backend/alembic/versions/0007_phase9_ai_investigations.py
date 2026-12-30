"""Phase 9 schema: AI Security Copilot, autonomous investigations, evidence, findings, recommendations, tool logs, knowledge base, usage & evaluations.

Revision ID: 0007_phase9_ai_investigations
Revises: 0006_phase8_soc_analytics
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0007_phase9_ai_investigations"
down_revision: str | None = "0006_phase8_soc_analytics"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "ai_conversations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("user_id", sa.String(36), nullable=False),
        sa.Column("user_email", sa.String(255), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("context_type", sa.String(32), nullable=True),
        sa.Column("context_ref", sa.String(120), nullable=True),
        sa.Column("is_archived", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_conversations_tenant_id", "ai_conversations", ["tenant_id"])
    op.create_index("ix_ai_conv_tenant_user", "ai_conversations", ["tenant_id", "user_id"])

    op.create_table(
        "ai_conversation_messages",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("conversation_id", sa.String(36), nullable=False),
        sa.Column("role", sa.String(24), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("structured_payload", sa.JSON(), nullable=True),
        sa.Column("citations", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=True),
        sa.Column("provider_status", sa.String(32), nullable=False),
        sa.Column("injection_flagged", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["conversation_id"], ["ai_conversations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_conversation_messages_tenant_id", "ai_conversation_messages", ["tenant_id"])
    op.create_index("ix_ai_msg_tenant_conv", "ai_conversation_messages", ["tenant_id", "conversation_id", "created_at"])

    op.create_table(
        "ai_investigations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("investigation_code", sa.String(40), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_id", sa.String(120), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("root_cause_payload", sa.JSON(), nullable=True),
        sa.Column("attack_techniques", sa.JSON(), nullable=False),
        sa.Column("confidence_level", sa.String(24), nullable=False),
        sa.Column("provider_used", sa.String(64), nullable=False),
        sa.Column("error_message", sa.String(500), nullable=False),
        sa.Column("retry_count", sa.Integer(), nullable=False),
        sa.Column("max_duration_seconds", sa.Integer(), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(36), nullable=True),
        sa.Column("assigned_to_email", sa.String(255), nullable=True),
        sa.Column("created_by_user_id", sa.String(36), nullable=True),
        sa.Column("created_by_email", sa.String(255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "investigation_code", name="uq_ai_inv_tenant_code"),
    )
    op.create_index("ix_ai_investigations_investigation_code", "ai_investigations", ["investigation_code"])
    op.create_index("ix_ai_investigations_tenant_id", "ai_investigations", ["tenant_id"])
    op.create_index("ix_ai_inv_tenant_status", "ai_investigations", ["tenant_id", "status"])
    op.create_index("ix_ai_inv_tenant_source", "ai_investigations", ["tenant_id", "source_type", "source_id"])

    op.create_table(
        "ai_investigation_steps",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("step_name", sa.String(80), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("detail", sa.String(500), nullable=False),
        sa.Column("output_summary", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["investigation_id"], ["ai_investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_investigation_steps_tenant_id", "ai_investigation_steps", ["tenant_id"])
    op.create_index("ix_ai_inv_step_tenant_inv", "ai_investigation_steps", ["tenant_id", "investigation_id", "step_index"])

    op.create_table(
        "ai_investigation_evidence",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("evidence_type", sa.String(32), nullable=False),
        sa.Column("source_id", sa.String(120), nullable=False),
        sa.Column("source_label", sa.String(200), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("relevance_score", sa.Integer(), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("analyst_annotation", sa.Text(), nullable=False),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["investigation_id"], ["ai_investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("investigation_id", "evidence_type", "source_id", name="uq_ai_ev_inv_type_src"),
    )
    op.create_index("ix_ai_investigation_evidence_tenant_id", "ai_investigation_evidence", ["tenant_id"])
    op.create_index("ix_ai_ev_tenant_inv", "ai_investigation_evidence", ["tenant_id", "investigation_id"])

    op.create_table(
        "ai_investigation_findings",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("classification", sa.String(32), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("is_ai_generated", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["investigation_id"], ["ai_investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_investigation_findings_tenant_id", "ai_investigation_findings", ["tenant_id"])
    op.create_index("ix_ai_find_tenant_inv", "ai_investigation_findings", ["tenant_id", "investigation_id"])

    op.create_table(
        "ai_recommendations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("investigation_id", sa.String(36), nullable=False),
        sa.Column("category", sa.String(48), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("reasoning_summary", sa.Text(), nullable=False),
        sa.Column("supporting_evidence_ids", sa.JSON(), nullable=False),
        sa.Column("risk_level", sa.String(24), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("requires_human_approval", sa.Boolean(), nullable=False),
        sa.Column("review_status", sa.String(24), nullable=False),
        sa.Column("reviewer_user_id", sa.String(36), nullable=True),
        sa.Column("reviewer_email", sa.String(255), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["investigation_id"], ["ai_investigations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_recommendations_tenant_id", "ai_recommendations", ["tenant_id"])
    op.create_index("ix_ai_rec_tenant_inv", "ai_recommendations", ["tenant_id", "investigation_id"])
    op.create_index("ix_ai_rec_tenant_status", "ai_recommendations", ["tenant_id", "review_status"])

    op.create_table(
        "ai_recommendation_reviews",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("recommendation_id", sa.String(36), nullable=False),
        sa.Column("reviewer_user_id", sa.String(36), nullable=True),
        sa.Column("reviewer_email", sa.String(255), nullable=True),
        sa.Column("from_status", sa.String(24), nullable=False),
        sa.Column("to_status", sa.String(24), nullable=False),
        sa.Column("comment", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["recommendation_id"], ["ai_recommendations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_recommendation_reviews_tenant_id", "ai_recommendation_reviews", ["tenant_id"])
    op.create_index("ix_ai_rec_rev_tenant_rec", "ai_recommendation_reviews", ["tenant_id", "recommendation_id"])

    op.create_table(
        "ai_tool_execution_logs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("user_id", sa.String(36), nullable=True),
        sa.Column("tool_name", sa.String(64), nullable=False),
        sa.Column("outcome", sa.String(24), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("result_count", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.String(255), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_tool_execution_logs_tenant_id", "ai_tool_execution_logs", ["tenant_id"])
    op.create_index("ix_ai_tool_tenant_ts", "ai_tool_execution_logs", ["tenant_id", "executed_at"])

    op.create_table(
        "ai_knowledge_entries",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("lessons_learned", sa.Text(), nullable=False),
        sa.Column("source_investigation_id", sa.String(36), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("review_status", sa.String(24), nullable=False),
        sa.Column("created_by_user_id", sa.String(36), nullable=True),
        sa.Column("created_by_email", sa.String(255), nullable=True),
        sa.Column("reviewed_by_user_id", sa.String(36), nullable=True),
        sa.Column("reviewed_by_email", sa.String(255), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_knowledge_entries_tenant_id", "ai_knowledge_entries", ["tenant_id"])
    op.create_index("ix_ai_kb_tenant_status", "ai_knowledge_entries", ["tenant_id", "review_status"])

    op.create_table(
        "ai_provider_usage",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("model", sa.String(120), nullable=False),
        sa.Column("operation", sa.String(48), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=True),
        sa.Column("output_tokens", sa.Integer(), nullable=True),
        sa.Column("estimated_cost_usd", sa.String(32), nullable=True),
        sa.Column("redaction_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_provider_usage_tenant_id", "ai_provider_usage", ["tenant_id"])
    op.create_index("ix_ai_usage_tenant_ts", "ai_provider_usage", ["tenant_id", "created_at"])

    op.create_table(
        "ai_evaluation_runs",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("dataset_name", sa.String(120), nullable=False),
        sa.Column("total_cases", sa.Integer(), nullable=False),
        sa.Column("passed_cases", sa.Integer(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column("case_results", sa.JSON(), nullable=False),
        sa.Column("run_by_user_id", sa.String(36), nullable=True),
        sa.Column("run_by_email", sa.String(255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_evaluation_runs_tenant_id", "ai_evaluation_runs", ["tenant_id"])
    op.create_index("ix_ai_eval_tenant_ts", "ai_evaluation_runs", ["tenant_id", "created_at"])


def downgrade() -> None:
    for idx, tbl in [
        ("ix_ai_eval_tenant_ts", "ai_evaluation_runs"),
        ("ix_ai_evaluation_runs_tenant_id", "ai_evaluation_runs"),
        ("ix_ai_usage_tenant_ts", "ai_provider_usage"),
        ("ix_ai_provider_usage_tenant_id", "ai_provider_usage"),
        ("ix_ai_kb_tenant_status", "ai_knowledge_entries"),
        ("ix_ai_knowledge_entries_tenant_id", "ai_knowledge_entries"),
        ("ix_ai_tool_tenant_ts", "ai_tool_execution_logs"),
        ("ix_ai_tool_execution_logs_tenant_id", "ai_tool_execution_logs"),
        ("ix_ai_rec_rev_tenant_rec", "ai_recommendation_reviews"),
        ("ix_ai_recommendation_reviews_tenant_id", "ai_recommendation_reviews"),
        ("ix_ai_rec_tenant_status", "ai_recommendations"),
        ("ix_ai_rec_tenant_inv", "ai_recommendations"),
        ("ix_ai_recommendations_tenant_id", "ai_recommendations"),
        ("ix_ai_find_tenant_inv", "ai_investigation_findings"),
        ("ix_ai_investigation_findings_tenant_id", "ai_investigation_findings"),
        ("ix_ai_ev_tenant_inv", "ai_investigation_evidence"),
        ("ix_ai_investigation_evidence_tenant_id", "ai_investigation_evidence"),
        ("ix_ai_inv_step_tenant_inv", "ai_investigation_steps"),
        ("ix_ai_investigation_steps_tenant_id", "ai_investigation_steps"),
        ("ix_ai_inv_tenant_source", "ai_investigations"),
        ("ix_ai_inv_tenant_status", "ai_investigations"),
        ("ix_ai_investigations_tenant_id", "ai_investigations"),
        ("ix_ai_investigations_investigation_code", "ai_investigations"),
        ("ix_ai_msg_tenant_conv", "ai_conversation_messages"),
        ("ix_ai_conversation_messages_tenant_id", "ai_conversation_messages"),
        ("ix_ai_conv_tenant_user", "ai_conversations"),
        ("ix_ai_conversations_tenant_id", "ai_conversations"),
    ]:
        op.drop_index(idx, table_name=tbl)
    for tbl in [
        "ai_evaluation_runs",
        "ai_provider_usage",
        "ai_knowledge_entries",
        "ai_tool_execution_logs",
        "ai_recommendation_reviews",
        "ai_recommendations",
        "ai_investigation_findings",
        "ai_investigation_evidence",
        "ai_investigation_steps",
        "ai_investigations",
        "ai_conversation_messages",
        "ai_conversations",
    ]:
        op.drop_table(tbl)
