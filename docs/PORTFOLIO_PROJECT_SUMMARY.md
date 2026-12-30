# RK-ARES — Portfolio Project Summary

**Title:** RK-ARES: Enterprise AI-Powered Security Operations & Risk Management Platform  
**Stack:** Python 3.13, FastAPI, SQLAlchemy, Alembic, PostgreSQL 16, React 19, TypeScript, Vite, Tailwind CSS 3, Docker

## Short Resume Description
Designed and engineered a multi-tenant, enterprise-grade SOC, SOAR, AI investigation, and security posture management platform featuring Argon2id/JWT/CSRF authentication, least-privilege RBAC, safe threat hunting, MITRE ATT&CK v14 subset mapping, bounded AI Copilot workflows, and explainable exposure scoring.

## Resume Bullet Points
- Architected a **multi-tenant FastAPI + PostgreSQL 16 platform** across 8 Alembic migrations and 31 RBAC-guarded React/TypeScript views, enforcing strict server-side tenant isolation and append-only audit logging.
- Built a **defense-in-depth auth & security layer** using Argon2id password hashing, HS256 JWTs in HttpOnly cookies, DB-hashed double-submit CSRF tokens, fail-closed production secret validation, and baseline HTTP security headers.
- Implemented a **safe structured Threat Hunting engine** with strict field/operator allowlists, parameterized SQLAlchemy queries, bounded complexity limits, and CSV formula-injection neutralization (CWE-1236).
- Engineered a **bounded AI Security Copilot & 12-step investigation engine** with a 10-tool read-only allowlist, secret/PII redaction, prompt-injection detection, and strict separation of deterministic facts vs AI hypotheses.
- Delivered **SOAR approvals & Risk Acceptance workflows** enforcing separation of duties (SoD), automatic expiration, and mandatory human approval for sensitive actions.
- Built **Enterprise Security Posture & Exposure Management** with passive asset discovery, CVE deduplication, deterministic 0–100 exposure scoring, remediation verification, and curated NIST CSF 2.0 / CIS v8 subset tracking.

## GitHub Repository Description & Topics
**Description:** Enterprise multi-tenant AI-assisted SOC, threat detection, hunting, SOAR, and security posture management platform (FastAPI, PostgreSQL 16, React 19, TypeScript).  
**Topics:** `cybersecurity`, `soc`, `soar`, `siem`, `threat-hunting`, `mitre-attack`, `fastapi`, `postgresql`, `react`, `typescript`, `multi-tenant`, `rbac`, `ai-security`

## Verified Technical Metrics (Actual Test Results)
- Backend pytest suite: **47 passed** (Phases 1–11 regression, migration upgrade/downgrade, security hardening, and bounded performance).
- Frontend Vitest suite: **7 passed**.
- ESLint: **0 errors, 0 warnings**.
- Production TypeScript/Vite build: **passed**.
