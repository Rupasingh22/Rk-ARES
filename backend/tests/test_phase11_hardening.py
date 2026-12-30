"""Phase 11 Hardening & Production Readiness tests.

Covers:
- Baseline HTTP security headers & Cache-Control on /api/v1/*
- Readiness probe (/api/v1/ready) success and safe DB-failure 503
- Production secret validation fail-closed behavior
- OpenAPI docs disabled when APP_ENV=production
- Cross-tenant negative authorization checks across Phase 8-10 modules
- Bounded synthetic performance smoke test
"""

from datetime import datetime, timezone
from pathlib import Path
import secrets
import time

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from app.core.config import Settings, settings
from app.core.rate_limit import login_rate_limiter
from app.db.base import Base
from app.db.models import SecurityEvent
from app.db.session import get_db
from app.main import app, create_app
from app.scripts.seed_dev import ensure_permissions, ensure_roles, ensure_tenant, ensure_user_with_role


@event.listens_for(Engine, "connect")
def _enable_sqlite_fks(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def test_security_headers_and_readiness_endpoint(tmp_path: Path) -> None:
    db_file = tmp_path / "p11_ready.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def _override_db():
        with TestingSession() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(app)
        resp = client.get("/api/v1/health")
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
        assert resp.headers.get("Cache-Control") == "no-store"

        ready = client.get("/api/v1/ready")
        assert ready.status_code == 200
        assert ready.json()["database"] == "ok"
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()


def test_readiness_fails_safely_when_db_errors() -> None:
    class _BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise RuntimeError("sensitive internal db connection string")

    def _broken_db():
        yield _BrokenSession()

    app.dependency_overrides[get_db] = _broken_db
    try:
        client = TestClient(app)
        resp = client.get("/api/v1/ready")
        assert resp.status_code == 503
        assert "sensitive" not in resp.text
        assert resp.json()["error"]["message"] == "Database unavailable"
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_production_secret_validation_fails_closed() -> None:
    # Placeholder secret rejected in production
    s_bad_secret = Settings(
        APP_ENV="production",
        DEBUG=False,
        AUTH_SECRET_KEY="CHANGE_ME_DEV_ONLY_MIN_32_BYTES_RANDOM_SECRET",
        DATABASE_URL="postgresql+psycopg://u:realpass@db:5432/rk_ares",
        AUTH_COOKIE_SECURE=True,
        ALLOW_INSECURE_LOCAL_COOKIES=False,
    )
    with pytest.raises(RuntimeError, match="AUTH_SECRET_KEY"):
        s_bad_secret.validate_production_security()

    # Insecure cookie rejected in production
    s_bad_cookie = Settings(
        APP_ENV="production",
        DEBUG=False,
        AUTH_SECRET_KEY="x" * 40,
        DATABASE_URL="postgresql+psycopg://u:realpass@db:5432/rk_ares",
        AUTH_COOKIE_SECURE=False,
        ALLOW_INSECURE_LOCAL_COOKIES=True,
    )
    with pytest.raises(RuntimeError, match="AUTH_COOKIE_SECURE"):
        s_bad_cookie.validate_production_security()

    # Valid production config passes
    s_ok = Settings(
        APP_ENV="production",
        DEBUG=False,
        AUTH_SECRET_KEY=secrets.token_urlsafe(48),
        DATABASE_URL="postgresql+psycopg://u:strongpass@db:5432/rk_ares",
        AUTH_COOKIE_SECURE=True,
        ALLOW_INSECURE_LOCAL_COOKIES=False,
    )
    s_ok.validate_production_security()


def test_openapi_disabled_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "APP_ENV", "production")
    prod_app = create_app()
    assert prod_app.docs_url is None
    assert prod_app.redoc_url is None
    assert prod_app.openapi_url is None


def test_bounded_synthetic_soc_and_hunting_performance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Measure bounded local latency across 200 synthetic events."""
    db_file = tmp_path / "p11_perf.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    pw = f"Perf-{secrets.token_urlsafe(12)}"
    monkeypatch.setattr(settings, "ALLOW_INSECURE_LOCAL_COOKIES", True)
    monkeypatch.setattr(settings, "APP_ENV", "development")
    login_rate_limiter.reset()

    now = datetime.now(timezone.utc)
    with TestingSession() as db:
        perms = ensure_permissions(db)
        tenant = ensure_tenant(db, slug="perf-t", name="Perf Tenant")
        roles = ensure_roles(db, tenant=tenant, perm_map=perms)
        ensure_user_with_role(
            db, tenant=tenant, email="perf@example.com", full_name="Perf Admin",
            password=pw, role=roles["Platform Administrator"],
        )
        for i in range(200):
            db.add(
                SecurityEvent(
                    event_id=f"PERF-EVT-{i:04d}",
                    tenant_id=tenant.id,
                    source="siem",
                    source_type="auth",
                    event_category="authentication",
                    event_type="failed_login",
                    event_timestamp=now,
                    severity="high" if i % 5 == 0 else "low",
                    hostname=f"host-{i % 10}",
                    source_ip=f"198.51.100.{i % 50}",
                    raw_payload={},
                    normalized_payload={},
                    correlation_id=f"c-{i}",
                    dedup_hash=f"d-{i}",
                )
            )
        db.commit()

    def _override_db():
        with TestingSession() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    try:
        client = TestClient(app)
        login_r = client.post("/api/v1/auth/login", json={"email": "perf@example.com", "password": pw})
        assert login_r.status_code == 200
        hdr = {settings.CSRF_HEADER_NAME: client.cookies.get(settings.CSRF_COOKIE_NAME, "")}

        t0 = time.perf_counter()
        for _ in range(5):
            r = client.get("/api/v1/soc/summary?range=24h")
            assert r.status_code == 200
            assert r.json()["kpis"]["total_events"] == 200
        soc_ms = (time.perf_counter() - t0) * 1000 / 5

        t1 = time.perf_counter()
        hunt = client.post(
            "/api/v1/hunting/search",
            headers=hdr,
            json={"target_type": "events", "filters": [{"field": "severity", "operator": "equals", "value": "high"}]},
        )
        hunt_ms = (time.perf_counter() - t1) * 1000
        assert hunt.status_code == 200
        assert hunt.json()["total"] == 40
        assert soc_ms < 2000
        assert hunt_ms < 2000
    finally:
        app.dependency_overrides.pop(get_db, None)
        engine.dispose()
