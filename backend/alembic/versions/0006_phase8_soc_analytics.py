"""Phase 8 schema: saved_hunting_queries, hunting_query_history, security_entities, entity_relationships, attack_technique_mappings, generated_reports.

Revision ID: 0006_phase8_soc_analytics
Revises: 0005_phase7_incidents_soar
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0006_phase8_soc_analytics"
down_revision: str | None = "0005_phase7_incidents_soar"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "saved_hunting_queries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("sort_by", sa.String(length=48), nullable=False),
        sa.Column("sort_dir", sa.String(length=8), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_by_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_saved_hunting_queries_tenant_id", "saved_hunting_queries", ["tenant_id"], unique=False)
    op.create_index("ix_saved_hunt_tenant_target", "saved_hunting_queries", ["tenant_id", "target_type"], unique=False)

    op.create_table(
        "hunting_query_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("saved_query_id", sa.String(length=36), nullable=True),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("filters", sa.JSON(), nullable=False),
        sa.Column("result_count", sa.Integer(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("executed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("executed_by_email", sa.String(length=255), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["saved_query_id"], ["saved_hunting_queries.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_hunting_query_history_tenant_id", "hunting_query_history", ["tenant_id"], unique=False)
    op.create_index("ix_hunt_hist_tenant_ts", "hunting_query_history", ["tenant_id", "executed_at"], unique=False)

    op.create_table(
        "security_entities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("value", sa.String(length=512), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "entity_type", "value", name="uq_entities_tenant_type_val"),
    )
    op.create_index("ix_security_entities_tenant_id", "security_entities", ["tenant_id"], unique=False)
    op.create_index("ix_entities_tenant_type", "security_entities", ["tenant_id", "entity_type"], unique=False)

    op.create_table(
        "entity_relationships",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("source_entity_id", sa.String(length=36), nullable=False),
        sa.Column("target_entity_id", sa.String(length=36), nullable=False),
        sa.Column("relationship_type", sa.String(length=48), nullable=False),
        sa.Column("source_record_type", sa.String(length=32), nullable=False),
        sa.Column("source_record_id", sa.String(length=64), nullable=True),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("is_hypothesis", sa.Boolean(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["source_entity_id"], ["security_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_entity_id"], ["security_entities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "source_entity_id", "target_entity_id", "relationship_type",
            name="uq_entity_rel_edge",
        ),
    )
    op.create_index("ix_entity_relationships_tenant_id", "entity_relationships", ["tenant_id"], unique=False)
    op.create_index("ix_entity_rel_tenant_src", "entity_relationships", ["tenant_id", "source_entity_id"], unique=False)
    op.create_index("ix_entity_rel_tenant_tgt", "entity_relationships", ["tenant_id", "target_entity_id"], unique=False)

    op.create_table(
        "attack_technique_mappings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_id", sa.String(length=64), nullable=False),
        sa.Column("tactic_id", sa.String(length=24), nullable=False),
        sa.Column("technique_id", sa.String(length=24), nullable=False),
        sa.Column("sub_technique_id", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id", "entity_type", "entity_id", "technique_id",
            name="uq_attack_map_entity_tech",
        ),
    )
    op.create_index("ix_attack_technique_mappings_tenant_id", "attack_technique_mappings", ["tenant_id"], unique=False)
    op.create_index("ix_attack_map_tenant_tech", "attack_technique_mappings", ["tenant_id", "technique_id"], unique=False)

    op.create_table(
        "generated_reports",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("report_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("report_type", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("generated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("generated_by_email", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "report_code", name="uq_reports_tenant_code"),
    )
    op.create_index("ix_generated_reports_report_code", "generated_reports", ["report_code"], unique=False)
    op.create_index("ix_generated_reports_tenant_id", "generated_reports", ["tenant_id"], unique=False)
    op.create_index("ix_reports_tenant_type", "generated_reports", ["tenant_id", "report_type"], unique=False)
    op.create_index("ix_reports_tenant_created", "generated_reports", ["tenant_id", "created_at"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_reports_tenant_created", table_name="generated_reports")
    op.drop_index("ix_reports_tenant_type", table_name="generated_reports")
    op.drop_index("ix_generated_reports_tenant_id", table_name="generated_reports")
    op.drop_index("ix_generated_reports_report_code", table_name="generated_reports")
    op.drop_table("generated_reports")

    op.drop_index("ix_attack_map_tenant_tech", table_name="attack_technique_mappings")
    op.drop_index("ix_attack_technique_mappings_tenant_id", table_name="attack_technique_mappings")
    op.drop_table("attack_technique_mappings")

    op.drop_index("ix_entity_rel_tenant_tgt", table_name="entity_relationships")
    op.drop_index("ix_entity_rel_tenant_src", table_name="entity_relationships")
    op.drop_index("ix_entity_relationships_tenant_id", table_name="entity_relationships")
    op.drop_table("entity_relationships")

    op.drop_index("ix_entities_tenant_type", table_name="security_entities")
    op.drop_index("ix_security_entities_tenant_id", table_name="security_entities")
    op.drop_table("security_entities")

    op.drop_index("ix_hunt_hist_tenant_ts", table_name="hunting_query_history")
    op.drop_index("ix_hunting_query_history_tenant_id", table_name="hunting_query_history")
    op.drop_table("hunting_query_history")

    op.drop_index("ix_saved_hunt_tenant_target", table_name="saved_hunting_queries")
    op.drop_index("ix_saved_hunting_queries_tenant_id", table_name="saved_hunting_queries")
    op.drop_table("saved_hunting_queries")
