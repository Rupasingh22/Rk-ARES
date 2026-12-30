"""Phase 7 schema: incidents, SOAR playbooks, versions, executions, approvals, response actions & logs.

Revision ID: 0005_phase7_incidents_soar
Revises: 0004_phase6_ai_ti_risk
Create Date: 2026-12-29
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0005_phase7_incidents_soar"
down_revision: str | None = "0004_phase6_ai_ti_risk"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "security_incidents",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("incident_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("priority", sa.String(length=24), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("assigned_to_user_id", sa.String(length=36), nullable=True),
        sa.Column("assigned_to_email", sa.String(length=255), nullable=True),
        sa.Column("evidence_refs", sa.JSON(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assigned_to_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "incident_code", name="uq_incidents_tenant_code"),
    )
    op.create_index("ix_security_incidents_incident_code", "security_incidents", ["incident_code"], unique=False)
    op.create_index("ix_security_incidents_tenant_id", "security_incidents", ["tenant_id"], unique=False)
    op.create_index("ix_incidents_tenant_status", "security_incidents", ["tenant_id", "status"], unique=False)
    op.create_index("ix_incidents_tenant_sev", "security_incidents", ["tenant_id", "severity"], unique=False)
    op.create_index("ix_incidents_tenant_assignee", "security_incidents", ["tenant_id", "assigned_to_user_id"], unique=False)

    op.create_table(
        "incident_alerts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("alert_id", sa.String(length=36), nullable=False),
        sa.Column("linked_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["security_alerts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["security_incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("incident_id", "alert_id", name="uq_incident_alerts_pair"),
    )
    op.create_index("ix_incident_alerts_tenant_id", "incident_alerts", ["tenant_id"], unique=False)
    op.create_index("ix_incident_alerts_tenant_inc", "incident_alerts", ["tenant_id", "incident_id"], unique=False)
    op.create_index("ix_incident_alerts_tenant_alert", "incident_alerts", ["tenant_id", "alert_id"], unique=False)

    op.create_table(
        "incident_notes",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("author_user_id", sa.String(length=36), nullable=True),
        sa.Column("author_email", sa.String(length=255), nullable=False),
        sa.Column("author_name", sa.String(length=120), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["security_incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_notes_tenant_id", "incident_notes", ["tenant_id"], unique=False)
    op.create_index("ix_incident_notes_tenant_inc_ts", "incident_notes", ["tenant_id", "incident_id", "created_at"], unique=False)

    op.create_table(
        "incident_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("from_value", sa.String(length=160), nullable=True),
        sa.Column("to_value", sa.String(length=160), nullable=True),
        sa.Column("detail", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["security_incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_incident_history_tenant_id", "incident_history", ["tenant_id"], unique=False)
    op.create_index("ix_incident_history_tenant_inc_ts", "incident_history", ["tenant_id", "incident_id", "created_at"], unique=False)

    op.create_table(
        "soar_playbooks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("playbook_code", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False),
        sa.Column("trigger_severities", sa.JSON(), nullable=False),
        sa.Column("trigger_categories", sa.JSON(), nullable=False),
        sa.Column("trigger_conditions", sa.JSON(), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("max_retries", sa.Integer(), nullable=False),
        sa.Column("created_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("updated_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "playbook_code", name="uq_soar_playbooks_tenant_code"),
    )
    op.create_index("ix_soar_playbooks_playbook_code", "soar_playbooks", ["playbook_code"], unique=False)
    op.create_index("ix_soar_playbooks_tenant_id", "soar_playbooks", ["tenant_id"], unique=False)
    op.create_index("ix_soar_playbooks_tenant_enabled", "soar_playbooks", ["tenant_id", "is_enabled"], unique=False)
    op.create_index("ix_soar_playbooks_tenant_trigger", "soar_playbooks", ["tenant_id", "trigger_type"], unique=False)

    op.create_table(
        "playbook_versions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False),
        sa.Column("trigger_severities", sa.JSON(), nullable=False),
        sa.Column("trigger_categories", sa.JSON(), nullable=False),
        sa.Column("trigger_conditions", sa.JSON(), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("requires_approval", sa.Boolean(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("max_retries", sa.Integer(), nullable=False),
        sa.Column("changed_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("playbook_id", "version", name="uq_playbook_versions_pair"),
    )
    op.create_index("ix_playbook_versions_tenant_id", "playbook_versions", ["tenant_id"], unique=False)
    op.create_index("ix_playbook_versions_tenant_pb", "playbook_versions", ["tenant_id", "playbook_id"], unique=False)

    op.create_table(
        "playbook_executions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("execution_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("playbook_id", sa.String(length=36), nullable=False),
        sa.Column("playbook_version", sa.Integer(), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False),
        sa.Column("trigger_entity_type", sa.String(length=32), nullable=True),
        sa.Column("trigger_entity_id", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("current_step_index", sa.Integer(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=False),
        sa.Column("triggered_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("triggered_by_email", sa.String(length=255), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["playbook_id"], ["soar_playbooks.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "execution_code", name="uq_pb_exec_tenant_code"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_pb_exec_tenant_idem"),
    )
    op.create_index("ix_playbook_executions_execution_code", "playbook_executions", ["execution_code"], unique=False)
    op.create_index("ix_playbook_executions_tenant_id", "playbook_executions", ["tenant_id"], unique=False)
    op.create_index("ix_pb_exec_tenant_status", "playbook_executions", ["tenant_id", "status"], unique=False)
    op.create_index("ix_pb_exec_tenant_pb", "playbook_executions", ["tenant_id", "playbook_id"], unique=False)

    op.create_table(
        "playbook_execution_steps",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=False),
        sa.Column("step_index", sa.Integer(), nullable=False),
        sa.Column("step_name", sa.String(length=160), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("condition", sa.JSON(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("output", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=False),
        sa.Column("approval_request_id", sa.String(length=36), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["execution_id"], ["playbook_executions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("execution_id", "step_index", name="uq_pb_exec_step_idx"),
    )
    op.create_index("ix_playbook_execution_steps_tenant_id", "playbook_execution_steps", ["tenant_id"], unique=False)
    op.create_index("ix_pb_exec_step_tenant_exec", "playbook_execution_steps", ["tenant_id", "execution_id"], unique=False)

    op.create_table(
        "approval_requests",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("approval_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=40), nullable=False),
        sa.Column("target_id", sa.String(length=160), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("risk_level", sa.String(length=24), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=36), nullable=False),
        sa.Column("requested_by_email", sa.String(length=255), nullable=False),
        sa.Column("assigned_approver_user_id", sa.String(length=36), nullable=True),
        sa.Column("assigned_approver_email", sa.String(length=255), nullable=True),
        sa.Column("decided_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("decided_by_email", sa.String(length=255), nullable=True),
        sa.Column("decision_comment", sa.Text(), nullable=False),
        sa.Column("require_separation_of_duties", sa.Boolean(), nullable=False),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "approval_code", name="uq_approvals_tenant_code"),
    )
    op.create_index("ix_approval_requests_approval_code", "approval_requests", ["approval_code"], unique=False)
    op.create_index("ix_approval_requests_tenant_id", "approval_requests", ["tenant_id"], unique=False)
    op.create_index("ix_approvals_tenant_status", "approval_requests", ["tenant_id", "status"], unique=False)
    op.create_index("ix_approvals_tenant_expires", "approval_requests", ["tenant_id", "expires_at"], unique=False)

    op.create_table(
        "approval_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("approval_request_id", sa.String(length=36), nullable=False),
        sa.Column("actor_user_id", sa.String(length=36), nullable=True),
        sa.Column("actor_email", sa.String(length=255), nullable=True),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("from_status", sa.String(length=32), nullable=True),
        sa.Column("to_status", sa.String(length=32), nullable=True),
        sa.Column("comment", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approval_request_id"], ["approval_requests.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_approval_history_tenant_id", "approval_history", ["tenant_id"], unique=False)
    op.create_index("ix_approval_history_tenant_req", "approval_history", ["tenant_id", "approval_request_id"], unique=False)

    op.create_table(
        "response_actions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("action_code", sa.String(length=40), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=40), nullable=False),
        sa.Column("target_id", sa.String(length=160), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("approval_request_id", sa.String(length=36), nullable=True),
        sa.Column("execution_id", sa.String(length=36), nullable=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.String(length=255), nullable=False),
        sa.Column("requested_by_user_id", sa.String(length=36), nullable=True),
        sa.Column("requested_by_email", sa.String(length=255), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "action_code", name="uq_response_actions_tenant_code"),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_response_actions_tenant_idem"),
    )
    op.create_index("ix_response_actions_action_code", "response_actions", ["action_code"], unique=False)
    op.create_index("ix_response_actions_tenant_id", "response_actions", ["tenant_id"], unique=False)
    op.create_index("ix_response_actions_tenant_status", "response_actions", ["tenant_id", "status"], unique=False)
    op.create_index("ix_response_actions_tenant_type", "response_actions", ["tenant_id", "action_type"], unique=False)

    op.create_table(
        "response_execution_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=36), nullable=False),
        sa.Column("response_action_id", sa.String(length=36), nullable=False),
        sa.Column("level", sa.String(length=16), nullable=False),
        sa.Column("message", sa.String(length=255), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["response_action_id"], ["response_actions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_response_execution_logs_tenant_id", "response_execution_logs", ["tenant_id"], unique=False)
    op.create_index("ix_response_logs_tenant_action", "response_execution_logs", ["tenant_id", "response_action_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_response_logs_tenant_action", table_name="response_execution_logs")
    op.drop_index("ix_response_execution_logs_tenant_id", table_name="response_execution_logs")
    op.drop_table("response_execution_logs")

    op.drop_index("ix_response_actions_tenant_type", table_name="response_actions")
    op.drop_index("ix_response_actions_tenant_status", table_name="response_actions")
    op.drop_index("ix_response_actions_tenant_id", table_name="response_actions")
    op.drop_index("ix_response_actions_action_code", table_name="response_actions")
    op.drop_table("response_actions")

    op.drop_index("ix_approval_history_tenant_req", table_name="approval_history")
    op.drop_index("ix_approval_history_tenant_id", table_name="approval_history")
    op.drop_table("approval_history")

    op.drop_index("ix_approvals_tenant_expires", table_name="approval_requests")
    op.drop_index("ix_approvals_tenant_status", table_name="approval_requests")
    op.drop_index("ix_approval_requests_tenant_id", table_name="approval_requests")
    op.drop_index("ix_approval_requests_approval_code", table_name="approval_requests")
    op.drop_table("approval_requests")

    op.drop_index("ix_pb_exec_step_tenant_exec", table_name="playbook_execution_steps")
    op.drop_index("ix_playbook_execution_steps_tenant_id", table_name="playbook_execution_steps")
    op.drop_table("playbook_execution_steps")

    op.drop_index("ix_pb_exec_tenant_pb", table_name="playbook_executions")
    op.drop_index("ix_pb_exec_tenant_status", table_name="playbook_executions")
    op.drop_index("ix_playbook_executions_tenant_id", table_name="playbook_executions")
    op.drop_index("ix_playbook_executions_execution_code", table_name="playbook_executions")
    op.drop_table("playbook_executions")

    op.drop_index("ix_playbook_versions_tenant_pb", table_name="playbook_versions")
    op.drop_index("ix_playbook_versions_tenant_id", table_name="playbook_versions")
    op.drop_table("playbook_versions")

    op.drop_index("ix_soar_playbooks_tenant_trigger", table_name="soar_playbooks")
    op.drop_index("ix_soar_playbooks_tenant_enabled", table_name="soar_playbooks")
    op.drop_index("ix_soar_playbooks_tenant_id", table_name="soar_playbooks")
    op.drop_index("ix_soar_playbooks_playbook_code", table_name="soar_playbooks")
    op.drop_table("soar_playbooks")

    op.drop_index("ix_incident_history_tenant_inc_ts", table_name="incident_history")
    op.drop_index("ix_incident_history_tenant_id", table_name="incident_history")
    op.drop_table("incident_history")

    op.drop_index("ix_incident_notes_tenant_inc_ts", table_name="incident_notes")
    op.drop_index("ix_incident_notes_tenant_id", table_name="incident_notes")
    op.drop_table("incident_notes")

    op.drop_index("ix_incident_alerts_tenant_alert", table_name="incident_alerts")
    op.drop_index("ix_incident_alerts_tenant_inc", table_name="incident_alerts")
    op.drop_index("ix_incident_alerts_tenant_id", table_name="incident_alerts")
    op.drop_table("incident_alerts")

    op.drop_index("ix_incidents_tenant_assignee", table_name="security_incidents")
    op.drop_index("ix_incidents_tenant_sev", table_name="security_incidents")
    op.drop_index("ix_incidents_tenant_status", table_name="security_incidents")
    op.drop_index("ix_security_incidents_tenant_id", table_name="security_incidents")
    op.drop_index("ix_security_incidents_incident_code", table_name="security_incidents")
    op.drop_table("security_incidents")
