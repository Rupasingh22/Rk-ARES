"""Comprehensive Phase 3 tests: Auth, RBAC, Tenant Isolation, CSRF, Rate Limit, Audit.

Runs against an isolated temporary SQLite database so it never touches rk_ares.
"""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.rate_limit import login_rate_limiter
from app.core.security import create_session_jwt, hash_csrf_token, hash_password
from app.db.base import Base
from app.db.models import AuditRecord, AuthSession, Role, Tenant, User
from app.db.session import get_db
from app.main import app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "rk_ares_phase3_test.db"
    engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    # Generate test-only ephemeral credentials (no hardcoded passwords)
    admin_pw = f"Adm-{secrets.token_urlsafe(12)}"
    user_pw = f"Usr-{secrets.token_urlsafe(12)}"

    monkeypatch.setattr(settings, "ALLOW_INSECURE_LOCAL_COOKIES", True)
    monkeypatch.setattr(settings, "APP_ENV", "development")
    login_rate_limiter.reset()

    with TestingSession() as db:
        perms = ensure_permissions(db)
        tenant_a = ensure_tenant(db, slug="tenant-a", name="Tenant Alpha")
        tenant_b = ensure_tenant(db, slug="tenant-b", name="Tenant Beta")
        roles_a = ensure_roles(db, tenant=tenant_a, perm_map=perms)
        roles_b = ensure_roles(db, tenant=tenant_b, perm_map=perms)

        admin_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="admin@a.example.com",
            full_name="Admin A",
            password=admin_pw,
            role=roles_a["Platform Administrator"],
        )
        analyst_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="analyst@a.example.com",
            full_name="Analyst A",
            password=user_pw,
            role=roles_a["SOC Analyst"],
        )
        auditor_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="auditor@a.example.com",
            full_name="Auditor A",
            password=user_pw,
            role=roles_a["Auditor / Read-only Reviewer"],
        )
        inactive_a = ensure_user_with_role(
            db,
            tenant=tenant_a,
            email="inactive@a.example.com",
            full_name="Inactive A",
            password=user_pw,
            role=roles_a["SOC Analyst"],
            is_active=False,
        )
        admin_b = ensure_user_with_role(
            db,
            tenant=tenant_b,
            email="admin@b.example.com",
            full_name="Admin B",
            password=admin_pw,
            role=roles_b["Platform Administrator"],
        )
        db.commit()

        ids = {
            "tenant_a_id": tenant_a.id,
            "tenant_b_id": tenant_b.id,
            "admin_a_id": admin_a.id,
            "analyst_a_id": analyst_a.id,
            "auditor_a_id": auditor_a.id,
            "inactive_a_id": inactive_a.id,
            "admin_b_id": admin_b.id,
            "role_b_analyst_id": roles_b["SOC Analyst"].id,
            "role_a_responder_id": roles_a["Incident Responder"].id,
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


def _login(client: TestClient, email: str, password: str):
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    return resp


def _csrf_headers(client: TestClient) -> dict[str, str]:
    token = client.cookies.get(settings.CSRF_COOKIE_NAME, "")
    return {settings.CSRF_HEADER_NAME: token} if token else {}


def test_successful_login_me_and_audit_record(test_env) -> None:
    client, SessionLocal, ids = test_env
    resp = _login(client, "admin@a.example.com", ids["admin_pw"])
    assert resp.status_code == 200
    body = resp.json()
    assert body["email"] == "admin@a.example.com"
    assert body["tenant"]["slug"] == "tenant-a"
    assert "Platform Administrator" in body["roles"]
    assert "audit:read" in body["permissions"]

    # Cookies issued
    assert settings.AUTH_COOKIE_NAME in client.cookies
    assert settings.CSRF_COOKIE_NAME in client.cookies

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["id"] == ids["admin_a_id"]

    # Audit record created and contains no password
    with SessionLocal() as db:
        entries = list(db.scalars(select(AuditRecord).where(AuditRecord.action == "auth.login_succeeded")))
        assert len(entries) == 1
        assert entries[0].tenant_id == ids["tenant_a_id"]
        assert ids["admin_pw"] not in entries[0].detail


def test_invalid_credentials_and_generic_error(test_env) -> None:
    client, SessionLocal, ids = test_env
    resp = _login(client, "admin@a.example.com", "wrong-password-value")
    assert resp.status_code == 401
    assert resp.json()["error"]["message"] == "Invalid credentials"

    resp_unknown = _login(client, "nobody@a.example.com", "wrong-password-value")
    assert resp_unknown.status_code == 401
    assert resp_unknown.json()["error"]["message"] == "Invalid credentials"

    with SessionLocal() as db:
        failures = list(db.scalars(select(AuditRecord).where(AuditRecord.action == "auth.login_failed")))
        assert len(failures) == 2


def test_inactive_user_rejected_with_generic_error(test_env) -> None:
    client, _SessionLocal, ids = test_env
    resp = _login(client, "inactive@a.example.com", ids["user_pw"])
    assert resp.status_code == 401
    assert resp.json()["error"]["message"] == "Invalid credentials"


def test_missing_authentication_rejected(test_env) -> None:
    client, _SessionLocal, _ids = test_env
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/audit").status_code == 401
    assert client.get("/api/v1/users").status_code == 401


def test_logout_invalidates_session(test_env) -> None:
    client, _SessionLocal, ids = test_env
    login_resp = _login(client, "admin@a.example.com", ids["admin_pw"])
    assert login_resp.status_code == 200
    saved_cookie = client.cookies.get(settings.AUTH_COOKIE_NAME)

    logout_resp = client.post("/api/v1/auth/logout", headers=_csrf_headers(client))
    assert logout_resp.status_code == 200
    assert logout_resp.json()["status"] == "logged_out"

    # Replaying the revoked JWT cookie must be rejected
    client.cookies.set(settings.AUTH_COOKIE_NAME, saved_cookie or "")
    assert client.get("/api/v1/auth/me").status_code == 401


def test_expired_session_rejected(test_env) -> None:
    client, SessionLocal, ids = test_env
    csrf_raw = secrets.token_urlsafe(32)
    expired_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    with SessionLocal() as db:
        sess = AuthSession(
            id="expired-session-id",
            tenant_id=ids["tenant_a_id"],
            user_id=ids["admin_a_id"],
            csrf_token_hash=hash_csrf_token(csrf_raw),
            expires_at=expired_at,
        )
        db.add(sess)
        db.commit()

    token, _ = create_session_jwt(
        user_id=ids["admin_a_id"],
        tenant_id=ids["tenant_a_id"],
        session_id="expired-session-id",
        expires_at=expired_at,
    )
    client.cookies.set(settings.AUTH_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, csrf_raw)
    assert client.get("/api/v1/auth/me").status_code == 401


def test_csrf_protection_blocks_missing_or_wrong_token(test_env) -> None:
    client, SessionLocal, ids = test_env
    assert _login(client, "admin@a.example.com", ids["admin_pw"]).status_code == 200

    # Missing CSRF header
    resp_missing = client.post("/api/v1/auth/logout")
    assert resp_missing.status_code == 403
    assert resp_missing.json()["error"]["message"] == "CSRF validation failed"

    # Wrong CSRF header
    resp_wrong = client.post(
        "/api/v1/auth/logout",
        headers={settings.CSRF_HEADER_NAME: "invalid-token"},
    )
    assert resp_wrong.status_code == 403

    with SessionLocal() as db:
        denied = list(db.scalars(select(AuditRecord).where(AuditRecord.action == "security.csrf_denied")))
        assert len(denied) == 2


def test_login_rate_limiting_returns_429(test_env) -> None:
    client, _SessionLocal, _ids = test_env
    for _ in range(settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS):
        r = _login(client, "admin@a.example.com", "bad-password")
        assert r.status_code == 401

    limited = _login(client, "admin@a.example.com", "bad-password")
    assert limited.status_code == 429


def test_rbac_permission_enforcement_and_audit(test_env) -> None:
    client, SessionLocal, ids = test_env
    # SOC Analyst does NOT have audit:read or users:manage
    assert _login(client, "analyst@a.example.com", ids["user_pw"]).status_code == 200
    assert client.get("/api/v1/audit").status_code == 403
    assert client.get("/api/v1/users").status_code == 403

    # Auditor CAN read audit logs and list users, CANNOT modify users
    assert client.post("/api/v1/auth/logout", headers=_csrf_headers(client)).status_code == 200
    assert _login(client, "auditor@a.example.com", ids["user_pw"]).status_code == 200
    assert client.get("/api/v1/audit").status_code == 200
    assert client.get("/api/v1/users").status_code == 200
    deny_write = client.patch(
        f"/api/v1/users/{ids['analyst_a_id']}/status",
        json={"is_active": False},
        headers=_csrf_headers(client),
    )
    assert deny_write.status_code == 403

    with SessionLocal() as db:
        denied = list(db.scalars(select(AuditRecord).where(AuditRecord.action == "authz.permission_denied")))
        assert len(denied) >= 3


def test_tenant_isolation_cross_tenant_read_write_and_role_assignment_denied(test_env) -> None:
    client, _SessionLocal, ids = test_env
    assert _login(client, "admin@a.example.com", ids["admin_pw"]).status_code == 200

    # List users returns ONLY Tenant A users
    users_resp = client.get("/api/v1/users")
    assert users_resp.status_code == 200
    returned_ids = {u["id"] for u in users_resp.json()}
    assert ids["admin_a_id"] in returned_ids
    assert ids["admin_b_id"] not in returned_ids

    # Cross-tenant user status write denied (404, no leak)
    cross_write = client.patch(
        f"/api/v1/users/{ids['admin_b_id']}/status",
        json={"is_active": False},
        headers=_csrf_headers(client),
    )
    assert cross_write.status_code == 404

    # Cross-tenant role assignment denied (Tenant B role -> Tenant A user)
    cross_role = client.post(
        f"/api/v1/users/{ids['analyst_a_id']}/roles",
        json={"role_id": ids["role_b_analyst_id"]},
        headers=_csrf_headers(client),
    )
    assert cross_role.status_code == 404

    # Same-tenant role assignment succeeds and is audited
    same_role = client.post(
        f"/api/v1/users/{ids['analyst_a_id']}/roles",
        json={"role_id": ids["role_a_responder_id"]},
        headers=_csrf_headers(client),
    )
    assert same_role.status_code == 200
    assert "Incident Responder" in same_role.json()["roles"]

    # Audit endpoint returns only Tenant A records
    audit_resp = client.get("/api/v1/audit?page=1&page_size=50")
    assert audit_resp.status_code == 200
    for item in audit_resp.json()["items"]:
        assert item["tenant_id"] == ids["tenant_a_id"]

    # Audit records cannot be modified or deleted via API
    assert client.delete("/api/v1/audit/any-id", headers=_csrf_headers(client)).status_code in {404, 405}
    assert client.patch("/api/v1/audit/any-id", json={}, headers=_csrf_headers(client)).status_code in {404, 405}


def test_health_endpoint_remains_public(test_env) -> None:
    client, _SessionLocal, _ids = test_env
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_password_hashing_uses_argon2id() -> None:
    pw = f"Test-{secrets.token_urlsafe(10)}"
    hashed = hash_password(pw)
    assert hashed.startswith("$argon2id$v=19$")
    assert pw not in hashed
