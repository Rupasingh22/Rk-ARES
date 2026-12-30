"""Phase 4 tests: invitation-based registration, event ingestion, normalization, dedup, RBAC, tenant isolation."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import settings
from app.core.permissions import DEFAULT_INVITED_ROLE_NAME
from app.core.rate_limit import login_rate_limiter, registration_rate_limiter
from app.db.base import Base
from app.db.models import AuditRecord, TenantInvitation
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role
from app.services.invitations import create_tenant_invitation


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def phase4_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase4_test.db"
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
    registration_rate_limiter.reset()

    with TestingSession() as db:
        perms = ensure_permissions(db)
        tenant_a = ensure_tenant(db, slug="alpha-cyber", name="Alpha Cyber")
        tenant_b = ensure_tenant(db, slug="beta-secops", name="Beta SecOps")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        admin_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="admin@alpha.example.com",
            full_name="Alpha Admin",
            password=admin_pw,
            role=roles_a["Platform Administrator"],
        )
        analyst_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="analyst@alpha.example.com",
            full_name="Alpha Analyst",
            password=user_pw,
            role=roles_a["SOC Analyst"],
        )
        admin_b = ensure_user_with_role(
            db,
            tenant=tenant_b,
            email="admin@beta.example.com",
            full_name="Beta Admin",
            password=admin_pw,
            role=roles_b["Platform Administrator"],
        )
        db.commit()

        ids = {
            "tenant_a_id": tenant_a.id,
            "tenant_b_id": tenant_b.id,
            "admin_a_id": admin_a.id,
            "analyst_a_id": analyst_a.id,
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


def test_invitation_registration_success_least_privilege_and_single_use(phase4_env) -> None:
    client, SessionLocal, ids = phase4_env
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200

    inv_resp = client.post(
        "/api/v1/invitations",
        json={"email_restriction": "new.user@alpha.example.com", "ttl_hours": 24},
        headers=_csrf(client),
    )
    assert inv_resp.status_code == 201
    invite_code = inv_resp.json()["invitation_code"]
    assert client.post("/api/v1/auth/logout", headers=_csrf(client)).status_code == 200

    strong_pw = f"Valid!{secrets.token_urlsafe(10)}9"
    # Even if client tries to pass role="Platform Administrator", backend ignores/enforces default role
    reg_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "New Reviewer",
            "email": "new.user@alpha.example.com",
            "password": strong_pw,
            "confirm_password": strong_pw,
            "invitation_code": invite_code,
            "role": "Platform Administrator",
        },
    )
    assert reg_resp.status_code == 201
    assert reg_resp.json()["default_role"] == DEFAULT_INVITED_ROLE_NAME

    # Reusing the same invitation must fail
    reuse_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Second Try",
            "email": "second@alpha.example.com",
            "password": strong_pw,
            "confirm_password": strong_pw,
            "invitation_code": invite_code,
        },
    )
    assert reuse_resp.status_code == 400

    # Newly registered user can sign in and only gets least-privilege default role
    me_login = _login(client, "new.user@alpha.example.com", strong_pw)
    assert me_login.status_code == 200
    assert me_login.json()["roles"] == [DEFAULT_INVITED_ROLE_NAME]
    assert "roles:manage" not in me_login.json()["permissions"]
    assert "events:ingest" not in me_login.json()["permissions"]

    with SessionLocal() as db:
        inv_row = db.scalar(select(TenantInvitation).where(TenantInvitation.tenant_id == ids["tenant_a_id"]))
        assert inv_row is not None
        assert invite_code not in inv_row.token_hash  # plaintext token never stored
        assert inv_row.used_at is not None


def test_registration_rejects_invalid_expired_duplicate_and_weak_password(phase4_env) -> None:
    client, SessionLocal, ids = phase4_env
    strong_pw = f"Valid!{secrets.token_urlsafe(10)}9"

    # Weak password rejected
    weak = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Weak Pw",
            "email": "weak@alpha.example.com",
            "password": "short",
            "confirm_password": "short",
            "invitation_code": "RKA-INVALID",
        },
    )
    assert weak.status_code == 400

    # Invalid invitation rejected
    bad_inv = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Bad Inv",
            "email": "bad@alpha.example.com",
            "password": strong_pw,
            "confirm_password": strong_pw,
            "invitation_code": "RKA-DOESNOTEXIST",
        },
    )
    assert bad_inv.status_code == 400

    # Expired invitation rejected
    with SessionLocal() as db:
        inv, raw_expired = create_tenant_invitation(
            db, tenant_id=ids["tenant_a_id"], created_by_user_id=ids["admin_a_id"], ttl_hours=1
        )
        inv.expires_at = datetime.now(timezone.utc) - timedelta(hours=2)
        db.add(inv)
        db.commit()

    exp_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Expired User",
            "email": "exp@alpha.example.com",
            "password": strong_pw,
            "confirm_password": strong_pw,
            "invitation_code": raw_expired,
        },
    )
    assert exp_resp.status_code == 400

    # Duplicate email in tenant rejected
    with SessionLocal() as db:
        _inv2, raw_dup = create_tenant_invitation(
            db, tenant_id=ids["tenant_a_id"], created_by_user_id=ids["admin_a_id"], ttl_hours=24
        )
    dup_resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Dup User",
            "email": "analyst@alpha.example.com",
            "password": strong_pw,
            "confirm_password": strong_pw,
            "invitation_code": raw_dup,
        },
    )
    assert dup_resp.status_code == 400


def test_event_ingestion_normalization_dedup_filtering_and_rbac(phase4_env) -> None:
    client, SessionLocal, ids = phase4_env

    # Analyst has events:read but NOT events:ingest
    assert _login(client, "analyst@alpha.example.com", ids["user_pw"]).status_code == 200
    denied = client.post(
        "/api/v1/events/generate-synthetic",
        json={"count": 3},
        headers=_csrf(client),
    )
    assert denied.status_code == 403
    assert client.post("/api/v1/auth/logout", headers=_csrf(client)).status_code == 200

    # Admin A ingests single event with alias severity/category and non-UTC timestamp
    assert _login(client, "admin@alpha.example.com", ids["admin_pw"]).status_code == 200
    single_payload = {
        "event_id": "EVT-NORM-001",
        "source": "Firewall logs",
        "source_type": "network",
        "event_category": "fw",
        "event_type": "egress_blocked",
        "event_timestamp": "2026-12-29T14:30:00+05:30",
        "severity": "SEV2",
        "hostname": "APP-NODE-07",
        "source_ip": "192.0.2.88",
        "destination_ip": "203.0.113.99",
        "raw_payload": {"rule": "block-4444"},
    }
    r1 = client.post("/api/v1/events", json=single_payload, headers=_csrf(client))
    assert r1.status_code == 201
    assert r1.json()["outcome"] == "stored"
    evt = r1.json()["event"]
    assert evt["event_category"] == "firewall"
    assert evt["severity"] == "high"
    assert evt["event_timestamp"].startswith("2026-12-29T09:00:00")
    assert evt["tenant_id"] == ids["tenant_a_id"]

    # Duplicate event rejected as duplicate (not stored twice)
    r_dup = client.post("/api/v1/events", json=single_payload, headers=_csrf(client))
    assert r_dup.status_code == 201
    assert r_dup.json()["outcome"] == "duplicate"

    # Batch ingestion mixes valid, duplicate, and invalid events
    batch_resp = client.post(
        "/api/v1/events/batch",
        json={
            "events": [
                single_payload,
                {
                    "event_id": "EVT-BATCH-001",
                    "source": "DNS resolver logs",
                    "event_category": "dns",
                    "event_type": "nxdomain_burst",
                    "event_timestamp": "2026-12-29T09:05:00Z",
                    "severity": "warn",
                },
                {
                    "event_id": "EVT-BAD-001",
                    "source": "Firewall logs",
                    "event_category": "unsupported_cat",
                    "event_type": "test",
                    "event_timestamp": "2026-12-29T09:05:00Z",
                    "severity": "low",
                },
            ]
        },
        headers=_csrf(client),
    )
    assert batch_resp.status_code == 200
    b = batch_resp.json()
    assert b["received"] == 3
    assert b["stored"] == 1
    assert b["duplicates"] == 1
    assert b["rejected"] == 1

    # Synthetic generator endpoint
    gen_resp = client.post(
        "/api/v1/events/generate-synthetic",
        json={"count": 5},
        headers=_csrf(client),
    )
    assert gen_resp.status_code == 200
    assert gen_resp.json()["stored"] == 5

    # Filtering by severity & category
    filtered = client.get("/api/v1/events?severity=high&category=firewall")
    assert filtered.status_code == 200
    assert any(item["event_id"] == "EVT-NORM-001" for item in filtered.json()["items"])

    # Tenant B cannot see Tenant A's events (strict tenant isolation)
    assert client.post("/api/v1/auth/logout", headers=_csrf(client)).status_code == 200
    assert _login(client, "admin@beta.example.com", ids["admin_pw"]).status_code == 200
    beta_list = client.get("/api/v1/events")
    assert beta_list.status_code == 200
    assert beta_list.json()["total"] == 0
    assert client.get("/api/v1/events/EVT-NORM-001").status_code == 404

    with SessionLocal() as db:
        ingested_audits = list(db.scalars(select(AuditRecord).where(AuditRecord.action == "events.ingested")))
        assert len(ingested_audits) >= 1
