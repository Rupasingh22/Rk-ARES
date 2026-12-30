"""Phase 8 tests: SOC Command Center, Threat Hunting, Entities, Timeline, Detection Analytics, ATT&CK, Reports, Realtime, Workspace, RBAC, CSRF, Tenant Isolation."""

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.rate_limit import login_rate_limiter
from app.db.base import Base
from app.db.models import (
    DetectionRule,
    IncidentAlert,
    SecurityAlert,
    SecurityEvent,
    SecurityIncident,
    ThreatIndicator,
)
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role
from app.services.hunting import sanitize_csv_cell
from app.services.realtime import SocEventBroker


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def phase8_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase8_test.db"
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
        tenant_a = ensure_tenant(db, slug="alpha-p8", name="Alpha Phase8")
        tenant_b = ensure_tenant(db, slug="beta-p8", name="Beta Phase8")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        admin_a = ensure_user_with_role(
            db, tenant=tenant_a, email="admin@alpha.example.com", full_name="Alpha Admin",
            password=admin_pw, role=roles_a["Platform Administrator"],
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
            "auditor_a_id": auditor_a.id,
            "admin_b_id": admin_b.id,
            "admin_pw": admin_pw,
            "user_pw": user_pw,
        }

    def _override_get_db():
        with TestingSession() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield {"session_factory": TestingSession, "ids": ids}
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return client.cookies.get(settings.CSRF_COOKIE_NAME, "")


def _seed_sample_data(session_factory, tenant_id: str, user_id: str, prefix: str = "A") -> dict[str, str]:
    now = datetime.now(timezone.utc)
    with session_factory() as db:
        rule = DetectionRule(
            tenant_id=tenant_id,
            rule_code=f"RULE-{prefix}-001",
            name="Brute Force Login",
            description="Detects repeated failed logins",
            category="authentication",
            severity="high",
            rule_type="threshold",
            conditions={},
            mitre_technique="T1110.001",
            is_enabled=True,
        )
        unmapped_rule = DetectionRule(
            tenant_id=tenant_id,
            rule_code=f"RULE-{prefix}-002",
            name="Custom Unmapped Rule",
            description="No ATT&CK mapping",
            category="custom",
            severity="low",
            rule_type="threshold",
            conditions={},
            mitre_technique=None,
            is_enabled=True,
        )
        db.add_all([rule, unmapped_rule])
        db.flush()

        evt = SecurityEvent(
            event_id=f"EVT-{prefix}-001",
            tenant_id=tenant_id,
            source="siem",
            source_type="auth",
            event_category="authentication",
            event_type="failed_login",
            event_timestamp=now - timedelta(minutes=10),
            severity="high",
            hostname=f"host-{prefix.lower()}.corp.local",
            source_ip="198.51.100.10" if prefix == "A" else "203.0.113.55",
            destination_ip="10.0.0.5",
            username=f"alice-{prefix.lower()}",
            raw_payload={"msg": "failed login"},
            normalized_payload={"process_name": "sshd"},
            correlation_id=f"corr-{prefix}",
            dedup_hash=f"dedup-{prefix}-001",
        )
        db.add(evt)

        alert = SecurityAlert(
            alert_code=f"ALT-{prefix}-001",
            tenant_id=tenant_id,
            rule_id=rule.id,
            rule_code=rule.rule_code,
            rule_name=rule.name,
            title=f"=cmd|Brute Force Alert {prefix}",  # tests CSV formula injection neutralization
            description="Repeated failed logins",
            severity="critical",
            status="investigating",
            category="authentication",
            source="siem",
            source_ip=evt.source_ip,
            hostname=evt.hostname,
            username=evt.username,
            mitre_technique="T1110.001",
            event_count=5,
            dedup_key=f"akey-{prefix}-001",
            assigned_to_user_id=user_id,
            first_seen_at=now - timedelta(minutes=20),
            last_seen_at=now - timedelta(minutes=5),
            detected_at=now - timedelta(minutes=10),
            acknowledged_at=now - timedelta(minutes=5),
        )
        db.add(alert)
        db.flush()

        inc = SecurityIncident(
            incident_code=f"INC-{prefix}-001",
            tenant_id=tenant_id,
            title=f"Incident {prefix}",
            severity="critical",
            priority="p1",
            category="authentication",
            status="investigating",
            assigned_to_user_id=user_id,
        )
        db.add(inc)
        db.flush()
        db.add(IncidentAlert(tenant_id=tenant_id, incident_id=inc.id, alert_id=alert.id))

        ind = ThreatIndicator(
            tenant_id=tenant_id,
            indicator_type="ip",
            value=evt.source_ip or "198.51.100.10",
            threat_category="brute_force",
            severity="high",
            confidence=85,
            source="internal",
        )
        db.add(ind)
        db.commit()
        return {"rule_id": rule.id, "alert_id": alert.id, "incident_id": inc.id}


def test_soc_empty_state_and_kpi_accuracy(phase8_env) -> None:
    ids = phase8_env["ids"]
    client = TestClient(app)
    csrf = _login(client, "admin@alpha.example.com", ids["admin_pw"])
    assert csrf

    # Empty state: no fabricated metrics
    empty_resp = client.get("/api/v1/soc/summary?range=7d")
    assert empty_resp.status_code == 200
    body = empty_resp.json()
    assert body["has_data"] is False
    assert body["kpis"]["total_events"] == 0
    assert body["kpis"]["mttd_minutes"] is None
    assert body["kpis"]["mttr_minutes"] is None
    assert body["kpis"]["response_success_rate"] is None

    # Seed real records and re-check
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_a_id"], ids["admin_a_id"], "A")
    filled = client.get("/api/v1/soc/summary?range=24h").json()
    assert filled["has_data"] is True
    assert filled["kpis"]["total_events"] == 1
    assert filled["kpis"]["active_alerts"] == 1
    assert filled["kpis"]["critical_alerts"] == 1
    assert filled["kpis"]["open_incidents"] == 1
    assert filled["kpis"]["mttd_minutes"] == pytest.approx(10.0, abs=0.5)
    assert filled["kpis"]["mttr_minutes"] == pytest.approx(5.0, abs=0.5)
    assert filled["kpis"]["alert_to_incident_rate"] == 100.0


def test_hunting_security_saved_queries_and_csv_safety(phase8_env) -> None:
    ids = phase8_env["ids"]
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_a_id"], ids["admin_a_id"], "A")
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_b_id"], ids["admin_b_id"], "B")

    client = TestClient(app)
    csrf = _login(client, "admin@alpha.example.com", ids["admin_pw"])
    headers = {settings.CSRF_HEADER_NAME: csrf}

    # SQL injection attempt is safely parameterized and returns 0 matches (or rejected field)
    sqli = client.post(
        "/api/v1/hunting/search",
        headers=headers,
        json={
            "target_type": "events",
            "filters": [{"field": "source_ip", "operator": "equals", "value": "' OR '1'='1"}],
        },
    )
    assert sqli.status_code == 200
    assert sqli.json()["total"] == 0

    # Disallowed field rejected
    bad_field = client.post(
        "/api/v1/hunting/search",
        headers=headers,
        json={
            "target_type": "events",
            "filters": [{"field": "raw_payload; DROP TABLE users;", "operator": "equals", "value": "x"}],
        },
    )
    assert bad_field.status_code == 400

    # Unsupported operator rejected
    bad_op = client.post(
        "/api/v1/hunting/search",
        headers=headers,
        json={
            "target_type": "events",
            "filters": [{"field": "severity", "operator": "regex_eval", "value": ".*"}],
        },
    )
    assert bad_op.status_code == 400

    # Valid tenant-scoped search returns only Tenant A
    ok = client.post(
        "/api/v1/hunting/search",
        headers=headers,
        json={
            "target_type": "events",
            "filters": [{"field": "severity", "operator": "in", "value": ["high", "critical"]}],
        },
    )
    assert ok.status_code == 200
    assert ok.json()["total"] == 1
    assert ok.json()["items"][0]["source_ip"] == "198.51.100.10"

    # Saved query CRUD + execute + history
    created = client.post(
        "/api/v1/hunting/saved",
        headers=headers,
        json={
            "name": "High Auth Events",
            "description": "Tenant A hunt",
            "target_type": "events",
            "filters": [{"field": "event_category", "operator": "equals", "value": "authentication"}],
        },
    )
    assert created.status_code == 201
    qid = created.json()["id"]

    exec_resp = client.post(f"/api/v1/hunting/saved/{qid}/execute", headers=headers)
    assert exec_resp.status_code == 200
    assert exec_resp.json()["total"] == 1

    hist = client.get("/api/v1/hunting/history")
    assert hist.status_code == 200
    assert len(hist.json()) >= 2

    # CSV formula injection protection
    assert sanitize_csv_cell("=cmd|calc") == "'=cmd|calc"
    csv_resp = client.post(
        "/api/v1/hunting/export",
        headers=headers,
        json={"target_type": "alerts", "filters": []},
    )
    assert csv_resp.status_code == 200
    assert "'=cmd|Brute Force Alert A" in csv_resp.text

    # Delete saved query
    del_resp = client.delete(f"/api/v1/hunting/saved/{qid}", headers=headers)
    assert del_resp.status_code == 200


def test_entities_graph_timeline_analytics_attack_reports_workspace(phase8_env) -> None:
    ids = phase8_env["ids"]
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_a_id"], ids["admin_a_id"], "A")
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_b_id"], ids["admin_b_id"], "B")

    client = TestClient(app)
    csrf = _login(client, "admin@alpha.example.com", ids["admin_pw"])
    headers = {settings.CSRF_HEADER_NAME: csrf}

    # Entities sync & graph
    sync = client.post("/api/v1/entities/sync", headers=headers)
    assert sync.status_code == 200
    assert sync.json()["entities_processed"] >= 3
    assert sync.json()["edges_created"] >= 2

    ents = client.get("/api/v1/entities")
    assert ents.status_code == 200
    assert ents.json()["total"] >= 3
    first_id = ents.json()["items"][0]["id"]

    graph = client.get(f"/api/v1/entities/{first_id}/graph?depth=2")
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) >= 1
    assert all(e["is_hypothesis"] is False for e in graph.json()["edges"])

    # Timeline
    tl = client.get("/api/v1/timeline")
    assert tl.status_code == 200
    assert tl.json()["total"] >= 2

    # Detection Analytics
    da = client.get("/api/v1/analytics/detections?range=30d")
    assert da.status_code == 200
    assert da.json()["summary"]["total_rules"] == 2

    # MITRE ATT&CK coverage + validation
    cov = client.get("/api/v1/attack-coverage")
    assert cov.status_code == 200
    assert cov.json()["summary"]["configured_covered_techniques"] == 1
    assert cov.json()["summary"]["unmapped_rules_count"] == 1

    bad_map = client.post(
        "/api/v1/attack-coverage/mappings",
        headers=headers,
        json={"entity_type": "rule", "entity_id": "x", "technique_id": "T9999"},
    )
    assert bad_map.status_code == 400

    # Reports generate + preview + CSV export
    rep = client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={"report_type": "daily_soc_summary"},
    )
    assert rep.status_code == 201
    rid = rep.json()["id"]
    preview = client.get(f"/api/v1/reports/{rid}")
    assert preview.status_code == 200
    rep_csv = client.get(f"/api/v1/reports/{rid}/export")
    assert rep_csv.status_code == 200
    assert "text/csv" in rep_csv.headers["content-type"]

    # Workspace
    ws = client.get("/api/v1/workspace")
    assert ws.status_code == 200
    assert ws.json()["counts"]["my_alerts"] == 1
    assert ws.json()["counts"]["my_incidents"] == 1


def test_rbac_csrf_and_cross_tenant_isolation(phase8_env) -> None:
    ids = phase8_env["ids"]
    _seed_sample_data(phase8_env["session_factory"], ids["tenant_a_id"], ids["admin_a_id"], "A")

    # Tenant A admin creates a report
    client_a = TestClient(app)
    csrf_a = _login(client_a, "admin@alpha.example.com", ids["admin_pw"])
    rep = client_a.post(
        "/api/v1/reports/generate",
        headers={settings.CSRF_HEADER_NAME: csrf_a},
        json={"report_type": "threat_intelligence_report"},
    )
    assert rep.status_code == 201
    report_a_id = rep.json()["id"]

    # Missing CSRF blocked
    no_csrf = client_a.post("/api/v1/hunting/search", json={"target_type": "events", "filters": []})
    assert no_csrf.status_code == 403

    # Tenant B admin cannot access Tenant A report
    client_b = TestClient(app)
    _login(client_b, "admin@beta.example.com", ids["admin_pw"])
    cross = client_b.get(f"/api/v1/reports/{report_a_id}")
    assert cross.status_code == 404

    # Auditor (read-only) cannot execute hunting queries or generate/export reports
    client_aud = TestClient(app)
    csrf_aud = _login(client_aud, "auditor@alpha.example.com", ids["user_pw"])
    assert client_aud.get("/api/v1/soc/summary").status_code == 200
    assert client_aud.get("/api/v1/reports").status_code == 200
    assert client_aud.post(
        "/api/v1/hunting/search",
        headers={settings.CSRF_HEADER_NAME: csrf_aud},
        json={"target_type": "events", "filters": []},
    ).status_code == 403
    assert client_aud.post(
        "/api/v1/reports/generate",
        headers={settings.CSRF_HEADER_NAME: csrf_aud},
        json={"report_type": "daily_soc_summary"},
    ).status_code == 403
    assert client_aud.get(f"/api/v1/reports/{report_a_id}/export").status_code == 403


def test_realtime_broker_tenant_isolation_and_secret_sanitization() -> None:
    async def _run() -> None:
        loop = asyncio.get_running_loop()
        broker = SocEventBroker()
        sub_a = broker.subscribe(tenant_id="tenant-a", user_id="u1", loop=loop)
        sub_b = broker.subscribe(tenant_id="tenant-b", user_id="u2", loop=loop)
        assert sub_a is not None and sub_b is not None

        delivered = broker.publish(
            tenant_id="tenant-a",
            event_type="alert.created",
            data={"alert_code": "ALT-1", "api_key": "SECRET-123", "password": "pw"},
            severity="high",
        )
        assert delivered == 1
        await asyncio.sleep(0)
        msg_a = sub_a.queue.get_nowait()
        assert msg_a["data"]["alert_code"] == "ALT-1"
        assert "api_key" not in msg_a["data"]
        assert "password" not in msg_a["data"]
        assert sub_b.queue.empty()

        broker.unsubscribe(sub_a)
        broker.unsubscribe(sub_b)

    asyncio.run(_run())
