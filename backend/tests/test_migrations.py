"""Verify Alembic migration upgrade and downgrade on an isolated temporary DB."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_alembic_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "rk_ares_migration_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    alembic_ini = Path(__file__).resolve().parent.parent / "alembic.ini"
    cfg = Config(str(alembic_ini))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")

    engine = create_engine(db_url)
    tables_after_up = set(inspect(engine).get_table_names())
    expected_tables = {
        "tenants",
        "users",
        "roles",
        "permissions",
        "user_roles",
        "role_permissions",
        "auth_sessions",
        "audit_records",
        "tenant_invitations",
        "security_events",
        "detection_rules",
        "detection_runs",
        "security_alerts",
        "alert_events",
        "alert_notes",
        "alert_history",
        "threat_indicators",
        "alert_indicator_matches",
        "event_indicator_matches",
        "risk_scores",
        "risk_score_history",
        "ai_analyses",
        "security_incidents",
        "incident_alerts",
        "incident_notes",
        "incident_history",
        "soar_playbooks",
        "playbook_versions",
        "playbook_executions",
        "playbook_execution_steps",
        "approval_requests",
        "approval_history",
        "response_actions",
        "response_execution_logs",
        "saved_hunting_queries",
        "hunting_query_history",
        "security_entities",
        "entity_relationships",
        "attack_technique_mappings",
        "generated_reports",
        "ai_conversations",
        "ai_conversation_messages",
        "ai_investigations",
        "ai_investigation_steps",
        "ai_investigation_evidence",
        "ai_investigation_findings",
        "ai_recommendations",
        "ai_recommendation_reviews",
        "ai_tool_execution_logs",
        "ai_knowledge_entries",
        "ai_provider_usage",
        "ai_evaluation_runs",
        "managed_assets",
        "asset_observations",
        "asset_discovery_candidates",
        "asset_relationships",
        "vulnerabilities",
        "asset_vulnerabilities",
        "vulnerability_history",
        "remediation_tasks",
        "remediation_history",
        "risk_acceptance_requests",
        "risk_acceptance_history",
        "security_frameworks",
        "security_controls",
        "control_assessments",
        "exposure_scores",
        "exposure_score_history",
    }
    assert expected_tables.issubset(tables_after_up)

    command.downgrade(cfg, "base")
    tables_after_down = set(inspect(engine).get_table_names())
    assert expected_tables.isdisjoint(tables_after_down)
    engine.dispose()
