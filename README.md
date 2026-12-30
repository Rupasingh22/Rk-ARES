# RK-ARES — Enterprise AI-Powered Security Operations & Risk Management Platform

**Version:** `1.0.0` (Phases 1–12 implemented)

RK-ARES is a full-stack, multi-tenant cybersecurity monitoring, detection, threat intelligence, SOAR, AI-assisted investigation, and security posture management platform built with **FastAPI**, **PostgreSQL 16**, **SQLAlchemy / Alembic**, **React 19**, **TypeScript**, **Vite**, and **Tailwind CSS v3**.

## System Architecture

```mermaid
flowchart LR
    UI["React 19 + TS + Tailwind (Vite)"] -->|HttpOnly JWT + CSRF| API["FastAPI API (/api/v1)"]
    API -->|SSE /api/v1/soc/stream| UI
    API --> AUTH["Auth, RBAC, Tenant Isolation"]
    API --> SOC["Detection, Alerts, Incidents, SOAR"]
    API --> HUNT["Analytics, Hunting, Entities, ATT&CK"]
    API --> AI["AI Copilot, Tool Registry & Investigations"]
    API --> POSTURE["Assets, Vulns, Exposure, Controls"]
    AUTH & SOC & HUNT & AI & POSTURE --> DB[("PostgreSQL 16 (Alembic 0001..0008)")]
    AI -.->|Optional, disabled by default| LLM["OpenAI-Compatible Provider"]
```

## Key Capabilities (Phases 1–12)
- **Identity & Access (Phases 3–4):** Argon2id hashing, HS256 JWT in HttpOnly cookies, double-submit + DB-hashed CSRF, server-side sessions, invitation-based onboarding, 7 SRS roles with least-privilege RBAC, strict multi-tenant isolation, append-only audit trail.
- **Detection & Alerts (Phase 5):** Normalized security event ingestion, configurable threshold/rule detection engine, deduplication, alert lifecycle, analyst notes, and activity history.
- **Threat Intelligence, Risk & AI (Phase 6):** IOC management and alert/event correlation, deterministic explainable risk scores (0–100), advisory AI threat analysis with secret redaction and prompt-injection defense.
- **Incidents & SOAR (Phase 7):** Incident workspace, versioned playbooks, mandatory human approval gates with separation of duties (SoD), dry-run & controlled response execution logs.
- **SOC Command Center & Hunting (Phase 8):** Real DB-backed KPIs (`MTTD`, `MTTR`, conversion rate), live local SSE stream, safe parameterized query builder with formula-safe CSV export, bounded entity relationship graph, unified timeline, detection analytics, MITRE ATT&CK v14 subset coverage, 8 report types, analyst workspace.
- **AI Security Copilot & Investigations (Phase 9):** Persistent conversations, 10-tool read-only allowlist registry, bounded 12-step investigation engine, deduplicated evidence, root-cause findings distinguishing facts vs hypotheses, recommendation review, knowledge base, synthetic guardrail evaluations.
- **Security Posture & Exposure (Phase 10):** Managed asset inventory + CSV import, passive telemetry discovery & reconciliation (no active scanning), CVE-deduplicated vulnerabilities, deterministic exposure scoring (0–100), remediation tasks with evidence verification, formal risk acceptance with SoD & auto-expiration, NIST CSF 2.0 & CIS v8 curated subsets, executive posture dashboard.
- **Hardening & Deployment (Phases 11–12):** Fail-closed production secret validation, defensive HTTP headers, `/api/v1/ready` DB readiness probe, OpenAPI disabled in production, Dockerfiles, isolated Compose stack, runbooks, and portfolio documentation.

## Local Windows Setup (PowerShell)
```powershell
# Backend
cd D:\new-project\RK-ARES\backend
.\.venv\Scripts\python.exe -m alembic current
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Frontend (new terminal)
cd D:\new-project\RK-ARES\frontend
npm run dev
```

## Verification Commands
```powershell
# Backend tests & migrations
cd D:\new-project\RK-ARES\backend
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m alembic heads

# Frontend tests, lint, and production build
cd D:\new-project\RK-ARES\frontend
npx vitest run
npm run lint
npm run build
```

## Documentation Index
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/DATABASE_DESIGN.md](docs/DATABASE_DESIGN.md)
- [docs/API_REFERENCE.md](docs/API_REFERENCE.md)
- [docs/USER_GUIDE.md](docs/USER_GUIDE.md)
- [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md)
- [docs/DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md)
- [docs/OPERATIONS_RUNBOOK.md](docs/OPERATIONS_RUNBOOK.md)
- [docs/DATABASE_BACKUP_RESTORE.md](docs/DATABASE_BACKUP_RESTORE.md)
- [docs/PHASE11_SECURITY_AUDIT.md](docs/PHASE11_SECURITY_AUDIT.md)
- [docs/PORTFOLIO_PROJECT_SUMMARY.md](docs/PORTFOLIO_PROJECT_SUMMARY.md)
- [CHANGELOG.md](CHANGELOG.md)

## Known Limitations
- Default `AI_PROVIDER=none` and `VULN_INTEL_PROVIDER=none` (no fabricated AI responses or active network scanning).
- Single-process in-memory SSE broker and rate limiters (use Redis/edge limits for multi-worker deployments).
- MITRE ATT&CK and NIST/CIS catalogs are curated, validated local subsets.
