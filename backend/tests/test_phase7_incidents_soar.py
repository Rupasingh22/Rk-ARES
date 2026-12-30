"""Phase 7 tests: incidents, SOAR playbooks, versioning, conditions, approvals, SoD, expiration, response framework, dry-run, RBAC, tenant isolation, audit."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.rate_limit import login_rate_limiter, soar_rate_limiter
from app.db.base import Base
from app.db.models import ApprovalRequest, AuditRecord
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role
from app.services.playbooks import matches_trigger


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def phase7_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase7_test.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    admin_pw = f"Adm-{secrets.token_urlsafe(12)}"
    user_pw = f"Usr-{secrets.token_urlsafe(12)}"

    monkeypatch.setattr(settings, "ALLOW_INSECURE_LOCAL_COOKIES", True)
    monkeypatch.setattr(settings, "APP_ENV", "development")
    monkeypatch.setattr(settings, "SOAR_RESPONSE_PROVIDER", "none")
    login_rate_limiter.reset()
    soar_rate_limiter.reset()

    with TestingSession() as db:
        perms = ensure_permissions(db)
        tenant_a = ensure_tenant(db, slug="alpha-p7", name="Alpha Phase7")
        tenant_b = ensure_tenant(db, slug="beta-p7", name="Beta Phase7")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        admin_a = ensure_user_with_role(
            db, tenant=tenant_a, email="admin@alpha.example.com", full_name="Alpha Admin",
            password=admin_pw, role=roles_a["Platform Administrator"],
        )
        manager_a = ensure_user_with_role(
            db, tenant=tenant_a, email="manager@alpha.example.com", full_name="Alpha Manager",
            password=user_pw, role=roles_a["Security Manager"],
        )
        analyst_a = ensure_user_with_role(
            db, tenant=tenant_a, email="analyst@alpha.example.com", full_name="Alpha Analyst",
            password=user_pw, role=roles_a["SOC Analyst"],
        )
        auditor_a = ensure_user_with_role(
            db, tenant=tenant_a, email="auditor@alpha.example.com", full_name="Alpha Auditor",
            password=user_pw, role=roles_a["Auditor / Read-only Reviewer"],
        )
        admin_b = ensure_user_with_role(
            db, tenant=tenant_b, email="admin@beta.example.com", full_name="Beta Admin",
            password=admin_pw, role=roles_b["Platform Administrator"],
        )
        db.commit()
        ids = {
            "tenant_a_id": tenant_a.id,
            "tenant_b_id": tenant_b.id,
            "admin_a_id": admin_a.id,
            "manager_a_id": manager_a.id,
            "analyst_a_id": analyst_a.id,
            "auditor_a_id": auditor_a.id,
            "admin_b_id": admin_b.id,
            "admin_pw": admin_pw,
            "user_pw": user_pw,
        }

    def _override_get_db():
        with TestingSession() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    client = TestClient(app)
    try:
        yield client, TestingSession, ids
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _csrf(client: TestClient) -> dict[str, str]:
    tok = client.cookies.get(settings.CSRF_COOKIE_NAME, "")
    return {settings.CSRF_HEADER_NAME: tok} if tok else {}


def _login(client: TestClient, email: str, password: str):
    return client.post("/api/v1/auth/login", json={"email": email, "password": password})


def _logout(client: TestClient):
    return client.post("/api/v1/auth/logout", headers=_csrf(client))


def _seed_alert(client: TestClient) -> str:
    client.post("/api/v1/detections/seed-defaults", headers=_csrf(client))
    client.post(
        "/api/v1/events",
        json={
            "event_id": f"EVT-P7-{secrets.token_hex(3)}",
            "source": "Endpoint security logs",
            "event_category": "suspicious_process",
            "event_type": "unsigned_script",
            "event_timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "critical",
            "hostname": "WKSTN-P7",
            "username": "alice@alpha.example.com",
            "source_ip": "198.51.100.88",
        },
        headers=_csrf(client),
    )
    alerts = client.get("/api/v1/alerts").json()["items"]
    assert len(alerts) >= 1
    return alerts[0]["alert_code"]


def test_incident_lifecycle_alerts_notes_evidence_and_rbac(phase7_env) -> None:
    client, SessionLocal, ids = phase7_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    alert_code = _seed_alert(client)

    inc_resp = client.post(
        "/api/v1/incidents",
        json={
            "title": "Suspected endpoint compromise",
            "description": "Investigating unsigned script execution.",
            "severity": "critical",
            "priority": "p1",
            "category": "endpoint",
            "alert_refs": [alert_code],
        },
        headers=_csrf(client),
    )
    assert inc_resp.status_code == 201
    inc_code = inc_resp.json()["incident_code"]
    assert inc_resp.json()["alert_count"] == 1

    # Assign owner (same tenant succeeds, cross-tenant fails)
    assert client.post(
        f"/api/v1/incidents/{inc_code}/assign",
        json={"user_id": ids["admin_b_id"]},
        headers=_csrf(client),
    ).status_code == 400
    assign_ok = client.post(
        f"/api/v1/incidents/{inc_code}/assign",
        json={"user_id": ids["analyst_a_id"]},
        headers=_csrf(client),
    )
    assert assign_ok.status_code == 200
    assert assign_ok.json()["assigned_to_email"] == "analyst@alpha.example.com"

    # Notes & evidence
    assert client.post(
        f"/api/v1/incidents/{inc_code}/notes",
        json={"content": "Collected volatile process list."},
        headers=_csrf(client),
    ).status_code == 201
    ev_resp = client.post(
        f"/api/v1/incidents/{inc_code}/evidence",
        json={"label": "Process dump", "reference": "sha256:abcd1234", "evidence_type": "hash"},
        headers=_csrf(client),
    )
    assert ev_resp.status_code == 200
    assert len(ev_resp.json()["evidence_refs"]) == 1

    # Lifecycle transitions
    for next_status in ("triage", "investigating", "containment", "resolved", "closed"):
        tr = client.post(
            f"/api/v1/incidents/{inc_code}/status",
            json={"status": next_status},
            headers=_csrf(client),
        )
        assert tr.status_code == 200
        assert tr.json()["status"] == next_status

    detail = client.get(f"/api/v1/incidents/{inc_code}").json()
    assert len(detail["related_alerts"]) == 1
    assert len(detail["related_events"]) == 1
    assert len(detail["notes"]) == 1
    assert len(detail["history"]) >= 7

    # SOC Analyst cannot close an incident (lacks incidents:close)
    assert _logout(client).status_code == 200
    assert _login(client, "analyst@alpha.example.com", ids["user_pw"]).status_code == 200
    assert client.post(
        f"/api/v1/incidents/{inc_code}/status",
        json={"status": "investigating"},
        headers=_csrf(client),
    ).status_code == 200
    assert client.post(
        f"/api/v1/incidents/{inc_code}/status",
        json={"status": "closed"},
        headers=_csrf(client),
    ).status_code == 403

    with SessionLocal() as db:
        actions = {a.action for a in db.scalars(select(AuditRecord))}
        assert "incident.created" in actions
        assert "incident.assigned" in actions
        assert "incident.status_changed" in actions
        assert "incident.note_added" in actions


def test_playbook_crud_versioning_conditions_and_execution(phase7_env) -> None:
    client, _SessionLocal, ids = phase7_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    alert_code = _seed_alert(client)

    # Disallowed/unknown action type rejected immediately
    bad_pb = client.post(
        "/api/v1/playbooks",
        json={
            "playbook_code": "PB-BAD",
            "name": "Bad Playbook",
            "steps": [{"name": "Evil", "action_type": "run_shell_command"}],
        },
        headers=_csrf(client),
    )
    assert bad_pb.status_code == 400

    # Valid sequential playbook with conditional step
    pb_resp = client.post(
        "/api/v1/playbooks",
        json={
            "playbook_code": "PB-AUTO-INC",
            "name": "Auto Incident & Risk Recalc",
            "description": "Creates incident and recalculates risk score.",
            "trigger_type": "alert",
            "trigger_severities": ["critical", "high"],
            "trigger_categories": ["suspicious_process"],
            "steps": [
                {
                    "name": "Create incident",
                    "action_type": "create_incident",
                    "parameters": {"title": "Playbook Incident", "severity": "high", "priority": "p2"},
                },
                {
                    "name": "Conditional skip step",
                    "action_type": "add_incident_note",
                    "parameters": {"content": "Should be skipped"},
                    "condition": {"field": "severity", "equals": "low"},
                },
                {
                    "name": "Add note on critical",
                    "action_type": "add_incident_note",
                    "parameters": {"content": "Critical severity confirmed"},
                    "condition": {"field": "severity", "equals": "critical"},
                },
                {
                    "name": "Recalculate risk",
                    "action_type": "recalculate_risk_score",
                    "parameters": {"target_id": alert_code},
                },
            ],
        },
        headers=_csrf(client),
    )
    assert pb_resp.status_code == 201
    pb_id = pb_resp.json()["id"]
    assert pb_resp.json()["version"] == 1

    # Update increments version
    upd = client.put(
        f"/api/v1/playbooks/{pb_id}",
        json={"description": "Updated v2"},
        headers=_csrf(client),
    )
    assert upd.status_code == 200
    assert upd.json()["version"] == 2

    # Dry-run execution
    dr = client.post(
        f"/api/v1/playbooks/{pb_id}/execute",
        json={"dry_run": True, "context": {"severity": "critical"}, "trigger_entity_id": alert_code},
        headers=_csrf(client),
    )
    assert dr.status_code == 200
    assert dr.json()["dry_run"] is True
    assert dr.json()["status"] == "completed"

    # Live execution with idempotency key
    ex1 = client.post(
        f"/api/v1/playbooks/{pb_id}/execute",
        json={
            "dry_run": False,
            "context": {"severity": "critical", "alert_code": alert_code},
            "trigger_entity_id": alert_code,
            "idempotency_key": "idem-pb-001",
        },
        headers=_csrf(client),
    )
    assert ex1.status_code == 200
    assert ex1.json()["status"] == "completed"
    statuses = {s["step_name"]: s["status"] for s in ex1.json()["steps"]}
    assert statuses["Create incident"] == "completed"
    assert statuses["Conditional skip step"] == "skipped"
    assert statuses["Add note on critical"] == "completed"
    assert statuses["Recalculate risk"] == "completed"

    # Re-running with same idempotency_key returns existing execution (no duplicate)
    ex2 = client.post(
        f"/api/v1/playbooks/{pb_id}/execute",
        json={"dry_run": False, "idempotency_key": "idem-pb-001"},
        headers=_csrf(client),
    )
    assert ex2.status_code == 200
    assert ex2.json()["id"] == ex1.json()["id"]

    # Check trigger helper
    from app.db.models import SoarPlaybook
    pb_obj = SoarPlaybook(
        tenant_id=ids["tenant_a_id"],
        playbook_code="X",
        name="X",
        is_enabled=True,
        trigger_type="alert",
        trigger_severities=["critical"],
        trigger_categories=["suspicious_process"],
        steps=[],
    )
    assert matches_trigger(pb_obj, trigger_type="alert", context={"severity": "critical", "category": "suspicious_process"}) is True
    assert matches_trigger(pb_obj, trigger_type="alert", context={"severity": "low", "category": "suspicious_process"}) is False


def test_approvals_sod_expiration_and_provider_unavailable(phase7_env) -> None:
    client, SessionLocal, ids = phase7_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200

    # Dry-run external action passes validation without executing
    dry = client.post(
        "/api/v1/response/execute",
        json={"action_type": "block_ip", "target_type": "ip", "target_id": "198.51.100.88", "dry_run": True},
        headers=_csrf(client),
    )
    assert dry.status_code == 200
    assert dry.json()["status"] == "dry_run"
    assert dry.json()["result"]["note"] == "Validation passed. No changes were executed."

    # Executing external action WITHOUT approval is blocked
    no_apr = client.post(
        "/api/v1/response/execute",
        json={"action_type": "block_ip", "target_type": "ip", "target_id": "198.51.100.88", "dry_run": False},
        headers=_csrf(client),
    )
    assert no_apr.status_code == 200
    assert no_apr.json()["status"] == "pending_approval"

    # Create approval request as Admin A
    apr_resp = client.post(
        "/api/v1/approvals",
        json={
            "action_type": "block_ip",
            "target_type": "ip",
            "target_id": "198.51.100.88",
            "reason": "Block suspicious C2 IP",
            "risk_level": "high",
            "require_separation_of_duties": True,
        },
        headers=_csrf(client),
    )
    assert apr_resp.status_code == 201
    apr_code = apr_resp.json()["approval_code"]
    apr_id = apr_resp.json()["id"]

    # Separation of duties: Admin A CANNOT approve their own request
    self_approve = client.post(
        f"/api/v1/approvals/{apr_code}/approve",
        json={"comment": "self"},
        headers=_csrf(client),
    )
    assert self_approve.status_code == 400
    assert "separation of duties" in self_approve.json()["error"]["message"].lower()

    # Security Manager approves it
    assert _logout(client).status_code == 200
    assert _login(client, "manager@alpha.example.com", ids["user_pw"]).status_code == 200
    ok_apr = client.post(
        f"/api/v1/approvals/{apr_code}/approve",
        json={"comment": "Verified with SOC lead"},
        headers=_csrf(client),
    )
    assert ok_apr.status_code == 200
    assert ok_apr.json()["status"] == "approved"

    # Now Admin executes with valid approval, but provider is 'none' -> must report 'unavailable', NEVER 'completed'
    assert _logout(client).status_code == 200
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    exec_unavail = client.post(
        "/api/v1/response/execute",
        json={
            "action_type": "block_ip",
            "target_type": "ip",
            "target_id": "198.51.100.88",
            "dry_run": False,
            "approval_request_id": apr_id,
        },
        headers=_csrf(client),
    )
    assert exec_unavail.status_code == 200
    assert exec_unavail.json()["status"] == "unavailable"

    # Expired approval cannot authorize execution
    exp_apr = client.post(
        "/api/v1/approvals",
        json={
            "action_type": "isolate_endpoint",
            "target_type": "host",
            "target_id": "WKSTN-01",
            "reason": "Isolate host",
            "risk_level": "critical",
        },
        headers=_csrf(client),
    ).json()
    with SessionLocal() as db:
        row = db.scalar(select(ApprovalRequest).where(ApprovalRequest.id == exp_apr["id"]))
        assert row is not None
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.add(row)
        db.commit()

    exp_exec = client.post(
        "/api/v1/response/execute",
        json={
            "action_type": "isolate_endpoint",
            "target_type": "host",
            "target_id": "WKSTN-01",
            "dry_run": False,
            "approval_request_id": exp_apr["id"],
        },
        headers=_csrf(client),
    )
    assert exp_exec.status_code == 200
    assert exp_exec.json()["status"] == "rejected"
    assert "expired" in exp_exec.json()["error_message"].lower()

    # Rejection requires comment
    rej_req = client.post(
        "/api/v1/approvals",
        json={
            "action_type": "disable_user",
            "target_type": "user",
            "target_id": "bob@alpha.example.com",
            "reason": "Disable account",
            "risk_level": "critical",
        },
        headers=_csrf(client),
    ).json()
    assert client.post(f"/api/v1/approvals/{rej_req['approval_code']}/reject", json={"comment": ""}, headers=_csrf(client)).status_code == 400
    assert client.post(f"/api/v1/approvals/{rej_req['approval_code']}/reject", json={"comment": "False positive"}, headers=_csrf(client)).status_code == 200


def test_phase7_playbook_approval_pause_rbac_and_tenant_isolation(phase7_env) -> None:
    client, _SessionLocal, ids = phase7_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200

    pb = client.post(
        "/api/v1/playbooks",
        json={
            "playbook_code": "PB-GATED",
            "name": "Gated IP Block",
            "steps": [{"name": "Block IP", "action_type": "block_ip", "parameters": {"target_id": "203.0.113.5"}}],
        },
        headers=_csrf(client),
    ).json()

    ex = client.post(
        f"/api/v1/playbooks/{pb['id']}/execute",
        json={"dry_run": False},
        headers=_csrf(client),
    ).json()
    assert ex["status"] == "awaiting_approval"

    # Cancel awaiting-approval execution
    cancelled = client.post(
        f"/api/v1/playbooks/executions/{ex['execution_code']}/cancel",
        headers=_csrf(client),
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    # Auditor (read-only) RBAC
    assert _logout(client).status_code == 200
    assert _login(client, "auditor@alpha.example.com", ids["user_pw"]).status_code == 200
    assert client.get("/api/v1/incidents").status_code == 200
    assert client.get("/api/v1/playbooks").status_code == 200
    assert client.get("/api/v1/approvals").status_code == 200
    assert client.get("/api/v1/response/summary").status_code == 200
    assert client.post("/api/v1/incidents", json={"title": "Nope"}, headers=_csrf(client)).status_code == 403
    assert client.post("/api/v1/response/execute", json={"action_type": "block_ip", "target_id": "1.2.3.4", "dry_run": True}, headers=_csrf(client)).status_code == 403

    # Tenant B strict isolation
    assert _logout(client).status_code == 200
    assert _login(client, "admin@beta.example.com", ids["admin_pw"]).status_code == 200
    assert client.get("/api/v1/incidents").json()["total"] == 0
    assert len(client.get("/api/v1/playbooks").json()) == 0
    assert len(client.get("/api/v1/approvals").json()) == 0
    assert client.get("/api/v1/response/summary").json()["total_actions"] == 0
