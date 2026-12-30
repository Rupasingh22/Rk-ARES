# RK-ARES Deployment Readiness

## Container Artifacts Added
- `backend/Dockerfile` (Python 3.13-slim, non-root `rkares` user, healthcheck)
- `backend/.dockerignore`
- `frontend/Dockerfile` (multi-stage Node 22 build + nginx 1.27-alpine runtime, healthcheck)
- `frontend/.dockerignore`
- `frontend/nginx.conf` (SPA fallback, defensive HTTP headers, SSE `proxy_buffering off`)
- `docker-compose.yml` (PostgreSQL 16 persistent volume, backend, frontend, loopback port bindings)

## Required Production Environment Variables
- `POSTGRES_PASSWORD` (strong unique password)
- `AUTH_SECRET_KEY` (minimum 32 random characters; no placeholders)
- `AUTH_COOKIE_SECURE=true`
- `ALLOW_INSECURE_LOCAL_COOKIES=false`
- `CORS_ORIGINS` (explicit HTTPS origin allowlist)
- `APP_ENV=production`
- `DEBUG=false`

## HTTPS Reverse Proxy Guidance
Terminate TLS in front of nginx/frontend (e.g., Caddy, Traefik, AWS ALB, or nginx TLS server block) and forward `X-Forwarded-Proto: https`. Ensure `proxy_buffering off;` is preserved on `/api/v1/soc/stream`.

## Verification Status
Container builds (`docker compose build` / `up`) were **not executed** in this environment if Docker is unavailable; verify locally before production rollout.
