# RK-ARES Database Design

**Engine:** PostgreSQL 16 · **ORM:** SQLAlchemy 2.x · **Migrations:** Alembic (`0001` → `0008_phase10_security_posture`).

## Migration History
1. `0001_phase3_auth_rbac_audit` — tenants, users, roles, permissions, sessions, audit_records
2. `0002_phase4_invitations_events` — tenant_invitations, security_events
3. `0003_phase5_detection_alerts` — detection_rules, detection_runs, security_alerts, alert_events, alert_notes, alert_history
4. `0004_phase6_ai_ti_risk` — threat_indicators, alert/event matches, risk_scores, risk_score_history, ai_analyses
5. `0005_phase7_incidents_soar` — security_incidents, incident_alerts/notes/history, soar_playbooks, playbook_versions/executions/steps, approval_requests/history, response_actions/logs
6. `0006_phase8_soc_analytics` — saved_hunting_queries, hunting_query_history, security_entities, entity_relationships, attack_technique_mappings, generated_reports
7. `0007_phase9_ai_investigations` — ai_conversations, ai_conversation_messages, ai_investigations/steps/evidence/findings, ai_recommendations/reviews, ai_tool_execution_logs, ai_knowledge_entries, ai_provider_usage, ai_evaluation_runs
8. `0008_phase10_security_posture` — managed_assets, asset_observations, asset_discovery_candidates, asset_relationships, vulnerabilities, asset_vulnerabilities, vulnerability_history, remediation_tasks/history, risk_acceptance_requests/history, security_frameworks, security_controls, control_assessments, exposure_scores/history

## Key Invariants
- Every tenant-owned table includes `tenant_id` FK referencing `tenants.id` with `ON DELETE RESTRICT`.
- All timestamps are timezone-aware UTC (`DateTime(timezone=True)`).
- Append-only history tables preserve auditability for alerts, incidents, risk scores, approvals, vulnerabilities, remediation, risk acceptance, and control assessments.
