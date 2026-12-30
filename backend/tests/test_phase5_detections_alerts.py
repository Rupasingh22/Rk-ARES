"""Phase 5 tests: detection rules, engine, threshold/sequence matching, deduplication, alerts, RBAC, tenant isolation, audit."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.rate_limit import login_rate_limiter
from app.db.base import Base
from app.db.models import AuditRecord
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def phase5_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase5_test.db"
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
    login_rate_limiter.reset()

    with TestingSession() as db:
        perms = ensure_permissions(db)
        tenant_a = ensure_tenant(db, slug="alpha-cyber", name="Alpha Cyber")
        tenant_b = ensure_tenant(db, slug="beta-secops", name="Beta SecOps")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        admin_a = ensure_user_with_role(
            db, tenant=tenant_a, email="admin@alpha.example.com", full_name="Alpha Admin",
            password=admin_pw, role=roles_a["Platform Administrator"],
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


def test_detection_rule_crud_toggle_and_seed_defaults(phase5_env) -> None:
    client, SessionLocal, ids = phase5_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200

    # Idempotent default rules seeding
    s1 = client.post("/api/v1/detections/seed-defaults", headers=_csrf(client))
    assert s1.status_code == 200
    assert s1.json()["created"] == 8
    s2 = client.post("/api/v1/detections/seed-defaults", headers=_csrf(client))
    assert s2.status_code == 200
    assert s2.json()["created"] == 0

    # Create custom rule
    create_resp = client.post(
        "/api/v1/detections/rules",
        json={
            "rule_code": "RULE-CUST-001",
            "name": "Suspicious Admin Keyword Login",
            "description": "Triggers on failed login containing keyword root",
            "category": "failed_login",
            "severity": "high",
            "rule_type": "threshold",
            "conditions": {"event_category": "failed_login", "keyword": "root", "group_by": ["source_ip"]},
            "threshold_count": 2,
            "time_window_minutes": 10,
            "remediation": "Block source IP",
            "mitre_tactic": "Credential Access",
            "mitre_technique": "T1110",
            "is_enabled": True,
        },
        headers=_csrf(client),
    )
    assert create_resp.status_code == 201
    rule = create_resp.json()
    assert rule["rule_code"] == "RULE-CUST-001"
    assert rule["version"] == 1

    # Duplicate rule code rejected with 409
    dup = client.post(
        "/api/v1/detections/rules",
        json={
            "rule_code": "RULE-CUST-001",
            "name": "Duplicate",
            "category": "failed_login",
            "severity": "low",
            "rule_type": "single_event",
            "conditions": {"event_category": "failed_login"},
        },
        headers=_csrf(client),
    )
    assert dup.status_code == 409

    # Update increments version
    upd = client.put(
        f"/api/v1/detections/rules/{rule['id']}",
        json={"name": "Updated Admin Keyword Rule", "severity": "critical"},
        headers=_csrf(client),
    )
    assert upd.status_code == 200
    assert upd.json()["version"] == 2
    assert upd.json()["severity"] == "critical"

    # Toggle disable / enable
    off = client.post(
        f"/api/v1/detections/rules/{rule['id']}/toggle",
        json={"is_enabled": False},
        headers=_csrf(client),
    )
    assert off.status_code == 200
    assert off.json()["is_enabled"] is False

    # Delete rule
    dl = client.delete(f"/api/v1/detections/rules/{rule['id']}", headers=_csrf(client))
    assert dl.status_code == 200
    assert client.get(f"/api/v1/detections/rules/{rule['id']}").status_code == 404

    with SessionLocal() as db:
        actions = {a.action for a in db.scalars(select(AuditRecord))}
        assert "detection_rule.created" in actions
        assert "detection_rule.updated" in actions
        assert "detection_rule.disabled" in actions
        assert "detection_rule.deleted" in actions


def test_threshold_sequence_auto_processing_and_deduplication(phase5_env) -> None:
    client, _SessionLocal, ids = phase5_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    assert client.post("/api/v1/detections/seed-defaults", headers=_csrf(client)).status_code == 200

    now = datetime.now(timezone.utc)
    # Ingest 3 failed logins + 1 successful login for same user/IP -> should trigger RULE-AUTH-001 (threshold) and RULE-AUTH-002 (sequence)
    events_batch = [
        {
            "event_id": f"EVT-BF-{i}",
            "source": "Identity audit logs",
            "event_category": "failed_login",
            "event_type": "invalid_password",
            "event_timestamp": (now - timedelta(minutes=10 - i)).isoformat(),
            "severity": "medium",
            "source_ip": "198.51.100.42",
            "username": "svc-deploy@example.com",
            "hostname": "APP-NODE-07",
        }
        for i in range(3)
    ]
    events_batch.append(
        {
            "event_id": "EVT-BF-OK",
            "source": "Identity audit logs",
            "event_category": "successful_login",
            "event_type": "sso_grant",
            "event_timestamp": (now - timedelta(minutes=5)).isoformat(),
            "severity": "low",
            "source_ip": "198.51.100.42",
            "username": "svc-deploy@example.com",
            "hostname": "APP-NODE-07",
        }
    )

    resp = client.post("/api/v1/events/batch", json={"events": events_batch}, headers=_csrf(client))
    assert resp.status_code == 200
    body = resp.json()
    assert body["stored"] == 4
    assert body["detection"]["status"] == "completed"
    assert body["detection"]["alerts_created"] >= 2

    alerts_list = client.get("/api/v1/alerts").json()
    rule_codes = {a["rule_code"] for a in alerts_list["items"]}
    assert "RULE-AUTH-001" in rule_codes
    assert "RULE-AUTH-002" in rule_codes
    initial_total = alerts_list["total"]

    # Re-running the engine must deduplicate instead of creating duplicate alerts
    rerun = client.post("/api/v1/detections/run", json={"lookback_hours": 24}, headers=_csrf(client))
    assert rerun.status_code == 200
    assert rerun.json()["alerts_created"] == 0
    assert rerun.json()["alerts_deduplicated"] >= 2
    assert client.get("/api/v1/alerts").json()["total"] == initial_total

    # Ingesting a 4th matching failed login updates existing alert event_count via deduplication
    extra = client.post(
        "/api/v1/events",
        json={
            "event_id": "EVT-BF-4",
            "source": "Identity audit logs",
            "event_category": "failed_login",
            "event_type": "invalid_password",
            "event_timestamp": (now - timedelta(minutes=2)).isoformat(),
            "severity": "medium",
            "source_ip": "198.51.100.42",
            "username": "svc-deploy@example.com",
            "hostname": "APP-NODE-07",
        },
        headers=_csrf(client),
    )
    assert extra.status_code == 201
    assert extra.json()["detection"]["alerts_created"] == 0
    assert client.get("/api/v1/alerts").json()["total"] == initial_total

    auth1_alert = next(
        a for a in client.get("/api/v1/alerts").json()["items"] if a["rule_code"] == "RULE-AUTH-001"
    )
    assert auth1_alert["event_count"] == 4


def test_alert_lifecycle_assignment_notes_dashboard_rbac_and_tenant_isolation(phase5_env) -> None:
    client, SessionLocal, ids = phase5_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    client.post("/api/v1/detections/seed-defaults", headers=_csrf(client))

    # Single-event rule trigger (suspicious_process -> critical alert)
    evt_resp = client.post(
        "/api/v1/events",
        json={
            "event_id": "EVT-EP-CRIT-1",
            "source": "Endpoint security logs",
            "event_category": "suspicious_process",
            "event_type": "unsigned_script",
            "event_timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": "critical",
            "hostname": "WKSTN-FIN-014",
            "username": "a.nair@example.com",
            "source_ip": "192.0.2.18",
        },
        headers=_csrf(client),
    )
    assert evt_resp.status_code == 201
    assert evt_resp.json()["detection"]["alerts_created"] == 1

    alert = client.get("/api/v1/alerts").json()["items"][0]
    code = alert["alert_code"]

    # Assign to Analyst A (same tenant) succeeds; assigning to Beta Admin (cross-tenant) fails
    bad_assign = client.post(
        f"/api/v1/alerts/{code}/assign",
        json={"user_id": ids["admin_b_id"]},
        headers=_csrf(client),
    )
    assert bad_assign.status_code == 400

    good_assign = client.post(
        f"/api/v1/alerts/{code}/assign",
        json={"user_id": ids["analyst_a_id"]},
        headers=_csrf(client),
    )
    assert good_assign.status_code == 200
    assert good_assign.json()["assigned_to_email"] == "analyst@alpha.example.com"

    # Status transitions
    ack = client.post(
        f"/api/v1/alerts/{code}/status",
        json={"status": "acknowledged", "reason": "Triage started"},
        headers=_csrf(client),
    )
    assert ack.status_code == 200
    assert ack.json()["acknowledged_at"] is not None

    inv = client.post(
        f"/api/v1/alerts/{code}/status",
        json={"status": "investigating"},
        headers=_csrf(client),
    )
    assert inv.status_code == 200

    res = client.post(
        f"/api/v1/alerts/{code}/status",
        json={"status": "resolved", "reason": "Confirmed benign script"},
        headers=_csrf(client),
    )
    assert res.status_code == 200
    assert res.json()["resolved_at"] is not None

    # Invalid direct transition resolved -> acknowledged rejected
    invalid = client.post(
        f"/api/v1/alerts/{code}/status",
        json={"status": "acknowledged"},
        headers=_csrf(client),
    )
    assert invalid.status_code == 400

    # Add note and check detail endpoint includes events, notes, and history
    note_resp = client.post(
        f"/api/v1/alerts/{code}/notes",
        json={"content": "Verified script hash against internal build log."},
        headers=_csrf(client),
    )
    assert note_resp.status_code == 201

    detail = client.get(f"/api/v1/alerts/{code}").json()
    assert len(detail["related_events"]) == 1
    assert len(detail["notes"]) == 1
    assert len(detail["history"]) >= 5

    # Dashboard aggregates match real data
    dash = client.get("/api/v1/alerts/dashboard?days=7").json()
    assert dash["total_alerts"] == 1
    assert dash["critical_alerts"] == 1
    assert dash["resolved_alerts"] == 1
    assert dash["open_alerts"] == 0
    assert len(dash["top_rules"]) == 1

    # Auditor (read-only) RBAC checks
    assert _logout(client).status_code == 200
    assert _login(client, "auditor@alpha.example.com", ids["user_pw"]).status_code == 200
    assert client.get("/api/v1/alerts").status_code == 200
    assert client.get("/api/v1/detections/rules").status_code == 200
    assert (
        client.post(f"/api/v1/alerts/{code}/status", json={"status": "investigating"}, headers=_csrf(client)).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/alerts/{code}/assign", json={"user_id": None}, headers=_csrf(client)).status_code
        == 403
    )
    assert (
        client.post("/api/v1/detections/rules", json={"rule_code": "R-NO", "name": "Nope", "category": "dns", "severity": "low", "conditions": {}}, headers=_csrf(client)).status_code
        == 403
    )

    # Tenant B strict isolation
    assert _logout(client).status_code == 200
    assert _login(client, "admin@beta.example.com", ids["admin_pw"]).status_code == 200
    assert client.get("/api/v1/alerts").json()["total"] == 0
    assert client.get(f"/api/v1/alerts/{code}").status_code == 404
    assert len(client.get("/api/v1/detections/rules").json()) == 0

    with SessionLocal() as db:
        actions = {a.action for a in db.scalars(select(AuditRecord))}
        assert "alert.assigned" in actions
        assert "alert.status_changed" in actions
        assert "alert.note_added" in actions
