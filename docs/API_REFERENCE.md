# RK-ARES API Reference (`/api/v1`)

All endpoints except `/health`, `/ready`, `/auth/login`, and invitation registration require a valid HttpOnly session cookie. State-changing methods require `X-CSRF-Token`.

| Prefix | Module | Key Endpoints |
| --- | --- | --- |
| `/health`, `/ready` | Health | `GET /health`, `GET /ready` |
| `/auth`, `/invitations`, `/users`, `/audit` | Identity & Audit | Login, logout, me, invitations, users, audit records |
| `/events`, `/detections`, `/alerts` | Detection | Ingest, evaluate, triage, assign, notes, history |
| `/threat-intel`, `/risk`, `/ai-analysis` | Intel & Risk | IOC CRUD, correlation, risk recalculation, advisory AI |
| `/incidents`, `/playbooks`, `/approvals`, `/response` | SOAR | Incident lifecycle, versioned playbooks, SoD approvals, dry-run response |
| `/soc`, `/hunting`, `/entities`, `/timeline`, `/analytics`, `/attack-coverage`, `/reports`, `/workspace` | SOC & Analytics | Summary, SSE `/stream`, safe query builder, CSV export, graph, ATT&CK subset, 8 report types |
| `/copilot`, `/investigations`, `/knowledge`, `/ai-quality` | AI Platform | Conversations, 10-tool registry, 12-step investigations, KB, guardrail evals |
| `/assets`, `/discovery`, `/vulnerabilities`, `/exposure`, `/remediation`, `/risk-acceptance`, `/controls`, `/posture` | Posture | Asset CRUD/CSV, passive discovery, CVE dedup, exposure 0–100, remediation verify, SoD risk acceptance, NIST/CIS subset, executive KPIs |
