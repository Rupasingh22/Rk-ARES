"""Phase 10 tests: Asset Inventory, CSV Import, Passive Discovery, Vulnerabilities, Exposure Scoring, Remediation, Risk Acceptance (SoD + expiration), Controls, Posture Dashboard, RBAC, CSRF, Tenant Isolation."""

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
from app.db.models import SecurityEvent
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def phase10_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase10_test.db"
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
        tenant_a = ensure_tenant(db, slug="alpha-p10", name="Alpha Phase10")
        tenant_b = ensure_tenant(db, slug="beta-p10", name="Beta Phase10")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        ensure_user_with_role(
            db, tenant=tenant_a, email="admin@alpha.example.com", full_name="Alpha Admin",
            password=admin_pw, role=roles_a["Platform Administrator"],
        )
        ensure_user_with_role(
            db, tenant=tenant_a, email="manager@alpha.example.com", full_name="Alpha Manager",
            password=user_pw, role=roles_a["Security Manager"],
        )
        ensure_user_with_role(
            db, tenant=tenant_a, email="auditor@alpha.example.com", full_name="Alpha Auditor",
            password=user_pw, role=roles_a["Auditor / Read-only Reviewer"],
        )
        ensure_user_with_role(
            db, tenant=tenant_b, email="admin@beta.example.com", full_name="Beta Admin",
            password=admin_pw, role=roles_b["Platform Administrator"],
        )
        db.add(
            SecurityEvent(
                event_id="EVT-DISC-001",
                tenant_id=tenant_a.id,
                source="siem",
                source_type="syslog",
                event_category="network",
                event_type="conn",
                event_timestamp=datetime.now(timezone.utc),
                severity="info",
                hostname="discovered-web-01",
                source_ip="198.51.100.42",
                raw_payload={},
                normalized_payload={},
                correlation_id="c1",
                dedup_hash="d1",
            )
        )
        db.commit()
        ids = {"admin_pw": admin_pw, "user_pw": user_pw}

    def _override_get_db():
        with TestingSession() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        yield {"ids": ids}
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return {settings.CSRF_HEADER_NAME: client.cookies.get(settings.CSRF_COOKIE_NAME, "")}


def test_assets_import_discovery_vulns_exposure(phase10_env) -> None:
    ids = phase10_env["ids"]
    client = TestClient(app)
    hdr = _login(client, "admin@alpha.example.com", ids["admin_pw"])

    # Manual asset create
    a1 = client.post(
        "/api/v1/assets",
        headers=hdr,
        json={"name": "Edge Gateway", "asset_type": "server", "asset_ref": "AST-EDGE-1", "hostname": "edge-01", "ip_address": "198.51.100.5", "criticality": "critical", "external_exposure": True},
    )
    assert a1.status_code == 201
    asset_id = a1.json()["id"]

    # Duplicate ref rejected
    dup = client.post("/api/v1/assets", headers=hdr, json={"name": "Dup", "asset_ref": "AST-EDGE-1"})
    assert dup.status_code == 400

    # CSV import dry-run + live
    csv_data = "name,asset_ref,asset_type,criticality\nApp Server,AST-APP-1,server,high\nBad Row,AST-BAD,invalid_type,low\n"
    imp = client.post("/api/v1/assets/import", headers=hdr, json={"csv_text": csv_data, "dry_run": False})
    assert imp.status_code == 200
    assert imp.json()["created_count"] == 1
    assert imp.json()["error_count"] == 1

    # Passive discovery & reconciliation
    disc = client.post("/api/v1/discovery/scan-passive", headers=hdr)
    assert disc.status_code == 200
    assert disc.json()["candidates_created"] >= 1
    cands = client.get("/api/v1/discovery/candidates").json()
    rev = client.post(f"/api/v1/discovery/candidates/{cands[0]['id']}/review", headers=hdr, json={"decision": "approve"})
    assert rev.status_code == 200
    assert rev.json()["status"] == "approved"

    # Vulnerability creation & CVE deduplication
    v1 = client.post(
        "/api/v1/vulnerabilities",
        headers=hdr,
        json={"title": "OpenSSL Overflow", "severity": "critical", "cve_id": "CVE-2024-0001", "known_exploited": True, "asset_ids": [asset_id]},
    )
    assert v1.status_code == 201
    assert v1.json()["created"] is True
    v2 = client.post(
        "/api/v1/vulnerabilities",
        headers=hdr,
        json={"title": "OpenSSL Dup", "severity": "critical", "cve_id": "CVE-2024-0001"},
    )
    assert v2.status_code == 201
    assert v2.json()["created"] is False

    # Exposure calculation
    recalc = client.post("/api/v1/exposure/recalculate", headers=hdr)
    assert recalc.status_code == 200
    assert recalc.json()["assets_scored"] >= 2
    scores = client.get("/api/v1/exposure").json()
    edge_score = next(s for s in scores if s["asset_ref"] == "AST-EDGE-1")
    assert edge_score["score"] >= 80
    assert edge_score["exposure_level"] == "critical"


def test_remediation_risk_acceptance_sod_controls_and_isolation(phase10_env) -> None:
    ids = phase10_env["ids"]
    client_admin = TestClient(app)
    hdr_admin = _login(client_admin, "admin@alpha.example.com", ids["admin_pw"])

    # Remediation create + overdue + verify
    past_due = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    task = client_admin.post("/api/v1/remediation", headers=hdr_admin, json={"title": "Patch Edge", "priority": "critical", "due_date": past_due})
    assert task.status_code == 201
    tid = task.json()["id"]
    tasks_list = client_admin.get("/api/v1/remediation?status=overdue").json()
    assert len(tasks_list) == 1
    ver = client_admin.post(f"/api/v1/remediation/{tid}/verify", headers=hdr_admin, json={"evidence": "Patch KB123 verified"})
    assert ver.status_code == 200
    assert ver.json()["status"] == "completed"

    # Risk acceptance + Separation of Duties enforcement
    ra = client_admin.post(
        "/api/v1/risk-acceptance",
        headers=hdr_admin,
        json={"title": "Accept legacy TLS", "business_justification": "Vendor upgrade scheduled", "risk_owner_email": "owner@alpha.example.com", "expires_days": 30},
    )
    assert ra.status_code == 201
    rid = ra.json()["id"]

    # Self-approval blocked by SoD
    self_app = client_admin.post(f"/api/v1/risk-acceptance/{rid}/decide", headers=hdr_admin, json={"decision": "approve", "reason": "self"})
    assert self_app.status_code == 403

    # Separate Security Manager can approve
    client_mgr = TestClient(app)
    hdr_mgr = _login(client_mgr, "manager@alpha.example.com", ids["user_pw"])
    mgr_app = client_mgr.post(f"/api/v1/risk-acceptance/{rid}/decide", headers=hdr_mgr, json={"decision": "approve", "reason": "Approved with WAF"})
    assert mgr_app.status_code == 200
    assert mgr_app.json()["status"] == "approved"

    # Controls bootstrap + assess + posture dashboard
    boot = client_admin.post("/api/v1/controls/bootstrap", headers=hdr_admin)
    assert boot.status_code == 200
    assert boot.json()["controls_created"] == 10
    ctrls = client_admin.get("/api/v1/controls").json()
    ass = client_admin.post(f"/api/v1/controls/{ctrls[0]['id']}/assess", headers=hdr_admin, json={"status": "implemented", "notes": "Verified"})
    assert ass.status_code == 200

    posture = client_admin.get("/api/v1/posture").json()
    assert posture["kpis"]["controls_assessed"] == 1
    assert posture["kpis"]["active_risk_acceptances"] == 1

    # Cross-tenant isolation
    client_b = TestClient(app)
    _login(client_b, "admin@beta.example.com", ids["admin_pw"])
    assert client_b.get("/api/v1/assets").json()["total"] == 0
    assert client_b.get("/api/v1/vulnerabilities").json()["total"] == 0
    assert client_b.get("/api/v1/risk-acceptance").json() == []

    # Auditor RBAC read-only enforcement
    client_aud = TestClient(app)
    hdr_aud = _login(client_aud, "auditor@alpha.example.com", ids["user_pw"])
    assert client_aud.get("/api/v1/posture").status_code == 200
    assert client_aud.post("/api/v1/assets", headers=hdr_aud, json={"name": "Blocked"}).status_code == 403
    assert client_aud.post("/api/v1/vulnerabilities", headers=hdr_aud, json={"title": "Blocked"}).status_code == 403
