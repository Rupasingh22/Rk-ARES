# RK-ARES v1.0.0 Release Notes

- **Database Schema Head:** `0008_phase10_security_posture`
- **Safe Defaults:** `AI_PROVIDER=none`, `VULN_INTEL_PROVIDER=none` (zero fabricated AI/vuln intel; no active network scanning).
- **Security Controls:** Argon2id, HttpOnly JWT, double-submit + DB-hashed CSRF, deny-by-default multi-tenant RBAC, SoD approvals, prompt-injection defense, secret redaction, CSV formula-injection neutralization, HTTP security headers, fail-closed production secret checks.
- **Pending Host Verification:** Live Docker Compose isolated stack startup, isolated PostgreSQL integration test suite, and optional real external AI provider smoke test.
