# RK-ARES Operations Runbook

## 1. Health & Readiness Endpoints
- **Liveness:** `GET /api/v1/health` — confirms FastAPI process is running.
- **Readiness:** `GET /api/v1/ready` — executes `SELECT 1` against PostgreSQL; returns `503` if unreachable.

## 2. Common Failure Procedures

### Backend Startup Failure
1. Inspect logs for `Production startup blocked:` messages.
2. Verify `AUTH_SECRET_KEY` is at least 32 random characters with no `CHANGE_ME` placeholder.
3. Verify `AUTH_COOKIE_SECURE=true`, `ALLOW_INSECURE_LOCAL_COOKIES=false`, and `DEBUG=false` when `APP_ENV=production`.
4. To safely replace a development JWT secret (will invalidate active sessions):
   ```powershell
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
   Update `AUTH_SECRET_KEY` in `backend/.env` and restart the API.

### PostgreSQL Connection Failure
1. Verify PostgreSQL 16 service is running on `127.0.0.1:5432`.
2. Check `DATABASE_URL` in `backend/.env` (never print or commit credentials).
3. Test `GET /api/v1/ready` after restoring DB connectivity.

### Migration Failure
1. Run `.\.venv\Scripts\python.exe -m alembic current` and `.\.venv\Scripts\python.exe -m alembic heads`.
2. Never run destructive database resets on production/development data.
3. Take a backup before running `alembic upgrade head`.

### AI Provider Failure
1. Check `GET /api/v1/copilot/status` and `/ai-quality`.
2. When unconfigured (`AI_PROVIDER=none`), RK-ARES safely degrades to deterministic evidence collection without fabricating AI responses.

### Authentication / CSRF Failures
1. Confirm browser is sending `rk_ares_session` (HttpOnly) and `rk_ares_csrf` cookies plus `X-CSRF-Token` header on POST/PUT/DELETE.
2. Check server logs for `security.csrf_denied` or `authz.permission_denied` audit records.

### High API Latency / SSE Disconnections
1. Check correlation IDs (`X-Correlation-ID`) in logs.
2. Note: SSE (`/api/v1/soc/stream`) requires reverse proxy buffering disabled (`proxy_buffering off;`).
