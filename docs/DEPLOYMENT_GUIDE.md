# RK-ARES Deployment Guide

## Environment Files Explained
- **Root `.env`:** Used **only** by Docker Compose (`docker-compose.yml` and `docker-compose.isolated.yml`). Copy from `.env.example`.
- **`backend/.env`:** Used for **local Windows development** (running `uvicorn` / `alembic` directly without Docker).
- Both files are excluded from Git via `.gitignore`. Never commit real secrets.

## Safe Isolated Docker Verification (Windows PowerShell)
Uses ports `15432` (PostgreSQL), `18000` (backend), and `18080` (frontend) plus a separate volume so your existing local PostgreSQL (`5432`) and `rk_ares` database are **never touched**.

```powershell
cd D:\new-project\RK-ARES
# 1. Ensure root .env has POSTGRES_PASSWORD and AUTH_SECRET_KEY (>= 32 chars)
docker compose -f docker-compose.isolated.yml config --quiet
docker compose -f docker-compose.isolated.yml up -d --build
docker compose -f docker-compose.isolated.yml ps

# 2. Apply migrations inside the isolated container DB
docker compose -f docker-compose.isolated.yml exec backend_test python -m alembic upgrade head

# 3. Verify health & readiness
Invoke-RestMethod http://127.0.0.1:18000/api/v1/health
Invoke-RestMethod http://127.0.0.1:18000/api/v1/ready

# 4. Safely stop (WITHOUT -v so volumes are preserved)
docker compose -f docker-compose.isolated.yml down
```

## Enabling an Optional Real AI Provider
In `backend/.env` (or root `.env` for Docker):
```env
AI_PROVIDER=openai_compatible
AI_API_BASE_URL=https://api.openai.com/v1
AI_API_KEY=<your-secret-key>
AI_MODEL=<your-model-name>
```
Leave `AI_PROVIDER=none` to keep deterministic, zero-cost local operation.
