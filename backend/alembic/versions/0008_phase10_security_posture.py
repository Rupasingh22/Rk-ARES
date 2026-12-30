"""Phase 10 schema: Enterprise Asset Inventory, Discovery, Vulnerabilities, Exposure Scoring, Remediation, Risk Acceptance & Security Controls.

Revision ID: 0008_phase10_security_posture
Revises: 0007_phase9_ai_investigations
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0008_phase10_security_posture"
down_revision: str | None = "0007_phase9_ai_investigations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "managed_assets",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_ref", sa.String(80), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("asset_type", sa.String(40), nullable=False),
        sa.Column("hostname", sa.String(160), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("environment", sa.String(40), nullable=False),
        sa.Column("business_owner", sa.String(160), nullable=True),
        sa.Column("department", sa.String(120), nullable=True),
        sa.Column("criticality", sa.String(24), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("operating_system", sa.String(120), nullable=True),
        sa.Column("data_sensitivity", sa.String(32), nullable=False),
        sa.Column("external_exposure", sa.Boolean(), nullable=False),
        sa.Column("discovery_source", sa.String(48), nullable=False),
        sa.Column("is_verified", sa.Boolean(), nullable=False),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "asset_ref", name="uq_managed_assets_tenant_ref"),
    )
    op.create_index("ix_managed_assets_tenant_id", "managed_assets", ["tenant_id"])
    op.create_index("ix_managed_assets_asset_ref", "managed_assets", ["asset_ref"])
    op.create_index("ix_assets_tenant_type", "managed_assets", ["tenant_id", "asset_type"])
    op.create_index("ix_assets_tenant_crit", "managed_assets", ["tenant_id", "criticality"])
    op.create_index("ix_assets_tenant_status", "managed_assets", ["tenant_id", "status"])

    op.create_table(
        "asset_observations",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("source_id", sa.String(120), nullable=False),
        sa.Column("observed_hostname", sa.String(160), nullable=True),
        sa.Column("observed_ip", sa.String(64), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_asset_observations_tenant_id", "asset_observations", ["tenant_id"])
    op.create_index("ix_asset_obs_tenant_asset", "asset_observations", ["tenant_id", "asset_id"])

    op.create_table(
        "asset_discovery_candidates",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("identifier_type", sa.String(24), nullable=False),
        sa.Column("identifier_value", sa.String(255), nullable=False),
        sa.Column("discovery_source", sa.String(48), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("observation_count", sa.Integer(), nullable=False),
        sa.Column("source_evidence_ref", sa.String(120), nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("reconciled_asset_id", sa.String(36), nullable=True),
        sa.Column("reviewed_by_email", sa.String(255), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "identifier_type", "identifier_value", name="uq_disc_cand_tenant_ident"),
    )
    op.create_index("ix_asset_discovery_candidates_tenant_id", "asset_discovery_candidates", ["tenant_id"])
    op.create_index("ix_disc_cand_tenant_status", "asset_discovery_candidates", ["tenant_id", "status"])

    op.create_table(
        "asset_relationships",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("target_type", sa.String(32), nullable=False),
        sa.Column("target_id", sa.String(120), nullable=False),
        sa.Column("relationship_type", sa.String(48), nullable=False),
        sa.Column("is_hypothesis", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_asset_relationships_tenant_id", "asset_relationships", ["tenant_id"])
    op.create_index("ix_asset_rel_tenant_asset", "asset_relationships", ["tenant_id", "asset_id"])

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("vuln_code", sa.String(40), nullable=False),
        sa.Column("cve_id", sa.String(40), nullable=True),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False),
        sa.Column("cvss_score", sa.String(12), nullable=True),
        sa.Column("cvss_version", sa.String(16), nullable=True),
        sa.Column("cwe_id", sa.String(32), nullable=True),
        sa.Column("known_exploited", sa.Boolean(), nullable=False),
        sa.Column("exploitation_source", sa.String(80), nullable=True),
        sa.Column("detection_source", sa.String(80), nullable=False),
        sa.Column("remediation_guidance", sa.Text(), nullable=False),
        sa.Column("assigned_to_email", sa.String(255), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("analyst_notes", sa.JSON(), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "vuln_code", name="uq_vuln_tenant_code"),
    )
    op.create_index("ix_vulnerabilities_tenant_id", "vulnerabilities", ["tenant_id"])
    op.create_index("ix_vulnerabilities_vuln_code", "vulnerabilities", ["vuln_code"])
    op.create_index("ix_vuln_tenant_status", "vulnerabilities", ["tenant_id", "status"])
    op.create_index("ix_vuln_tenant_sev", "vulnerabilities", ["tenant_id", "severity"])
    op.create_index("ix_vuln_tenant_cve", "vulnerabilities", ["tenant_id", "cve_id"])

    op.create_table(
        "asset_vulnerabilities",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("vulnerability_id", sa.String(36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("asset_id", "vulnerability_id", name="uq_asset_vuln_pair"),
    )
    op.create_index("ix_asset_vulnerabilities_tenant_id", "asset_vulnerabilities", ["tenant_id"])
    op.create_index("ix_asset_vuln_tenant", "asset_vulnerabilities", ["tenant_id", "asset_id"])

    op.create_table(
        "vulnerability_history",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("vulnerability_id", sa.String(36), nullable=False),
        sa.Column("actor_email", sa.String(255), nullable=True),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("from_status", sa.String(32), nullable=True),
        sa.Column("to_status", sa.String(32), nullable=True),
        sa.Column("detail", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vulnerability_history_tenant_id", "vulnerability_history", ["tenant_id"])
    op.create_index("ix_vuln_hist_tenant_vuln", "vulnerability_history", ["tenant_id", "vulnerability_id"])

    op.create_table(
        "remediation_tasks",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("task_code", sa.String(40), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("vulnerability_id", sa.String(36), nullable=True),
        sa.Column("asset_id", sa.String(36), nullable=True),
        sa.Column("incident_id", sa.String(36), nullable=True),
        sa.Column("assigned_to_email", sa.String(255), nullable=True),
        sa.Column("priority", sa.String(24), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("verification_evidence", sa.Text(), nullable=False),
        sa.Column("verified_by_email", sa.String(255), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "task_code", name="uq_rem_task_tenant_code"),
    )
    op.create_index("ix_remediation_tasks_tenant_id", "remediation_tasks", ["tenant_id"])
    op.create_index("ix_remediation_tasks_task_code", "remediation_tasks", ["task_code"])
    op.create_index("ix_rem_task_tenant_status", "remediation_tasks", ["tenant_id", "status"])

    op.create_table(
        "remediation_history",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("task_id", sa.String(36), nullable=False),
        sa.Column("actor_email", sa.String(255), nullable=True),
        sa.Column("from_status", sa.String(32), nullable=True),
        sa.Column("to_status", sa.String(32), nullable=True),
        sa.Column("note", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["task_id"], ["remediation_tasks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_history_tenant_id", "remediation_history", ["tenant_id"])
    op.create_index("ix_rem_hist_tenant_task", "remediation_history", ["tenant_id", "task_id"])

    op.create_table(
        "risk_acceptance_requests",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("acceptance_code", sa.String(40), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("business_justification", sa.Text(), nullable=False),
        sa.Column("compensating_controls", sa.Text(), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=True),
        sa.Column("vulnerability_id", sa.String(36), nullable=True),
        sa.Column("risk_owner_email", sa.String(255), nullable=False),
        sa.Column("requested_by_user_id", sa.String(36), nullable=False),
        sa.Column("requested_by_email", sa.String(255), nullable=False),
        sa.Column("approved_by_user_id", sa.String(36), nullable=True),
        sa.Column("approved_by_email", sa.String(255), nullable=True),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("decision_reason", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "acceptance_code", name="uq_risk_acc_tenant_code"),
    )
    op.create_index("ix_risk_acceptance_requests_tenant_id", "risk_acceptance_requests", ["tenant_id"])
    op.create_index("ix_risk_acceptance_requests_acceptance_code", "risk_acceptance_requests", ["acceptance_code"])
    op.create_index("ix_risk_acc_tenant_status", "risk_acceptance_requests", ["tenant_id", "status"])

    op.create_table(
        "risk_acceptance_history",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(36), nullable=False),
        sa.Column("actor_email", sa.String(255), nullable=True),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("from_status", sa.String(24), nullable=True),
        sa.Column("to_status", sa.String(24), nullable=True),
        sa.Column("comment", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["request_id"], ["risk_acceptance_requests.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_risk_acceptance_history_tenant_id", "risk_acceptance_history", ["tenant_id"])
    op.create_index("ix_risk_acc_hist_tenant_req", "risk_acceptance_history", ["tenant_id", "request_id"])

    op.create_table(
        "security_frameworks",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("code", sa.String(48), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("version", sa.String(40), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "code", name="uq_sec_fw_tenant_code"),
    )
    op.create_index("ix_security_frameworks_tenant_id", "security_frameworks", ["tenant_id"])

    op.create_table(
        "security_controls",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("framework_id", sa.String(36), nullable=False),
        sa.Column("control_ref", sa.String(48), nullable=False),
        sa.Column("family", sa.String(120), nullable=False),
        sa.Column("title", sa.String(200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("implementation_status", sa.String(32), nullable=False),
        sa.Column("owner_email", sa.String(255), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_review_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["framework_id"], ["security_frameworks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "control_ref", name="uq_sec_ctrl_tenant_ref"),
    )
    op.create_index("ix_security_controls_tenant_id", "security_controls", ["tenant_id"])
    op.create_index("ix_sec_ctrl_tenant_fw", "security_controls", ["tenant_id", "framework_id"])

    op.create_table(
        "control_assessments",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("control_id", sa.String(36), nullable=False),
        sa.Column("assessor_email", sa.String(255), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("assessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["control_id"], ["security_controls.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_control_assessments_tenant_id", "control_assessments", ["tenant_id"])
    op.create_index("ix_ctrl_assess_tenant_ctrl", "control_assessments", ["tenant_id", "control_id"])

    op.create_table(
        "exposure_scores",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("exposure_level", sa.String(24), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("missing_data_notes", sa.JSON(), nullable=False),
        sa.Column("calculated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "asset_id", name="uq_exposure_tenant_asset"),
    )
    op.create_index("ix_exposure_scores_tenant_id", "exposure_scores", ["tenant_id"])
    op.create_index("ix_exposure_tenant_score", "exposure_scores", ["tenant_id", "score"])

    op.create_table(
        "exposure_score_history",
        sa.Column("id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(36), nullable=False),
        sa.Column("asset_id", sa.String(36), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("exposure_level", sa.String(24), nullable=False),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("calculated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["managed_assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_exposure_score_history_tenant_id", "exposure_score_history", ["tenant_id"])
    op.create_index("ix_exposure_hist_tenant_asset", "exposure_score_history", ["tenant_id", "asset_id", "calculated_at"])


def downgrade() -> None:
    for tbl in [
        "exposure_score_history",
        "exposure_scores",
        "control_assessments",
        "security_controls",
        "security_frameworks",
        "risk_acceptance_history",
        "risk_acceptance_requests",
        "remediation_history",
        "remediation_tasks",
        "vulnerability_history",
        "asset_vulnerabilities",
        "vulnerabilities",
        "asset_relationships",
        "asset_discovery_candidates",
        "asset_observations",
        "managed_assets",
    ]:
        op.drop_table(tbl)
