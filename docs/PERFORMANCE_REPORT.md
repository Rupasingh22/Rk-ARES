# RK-ARES Performance & Reliability Report

## Test Environment
- **OS:** Windows (sandboxed execution)
- **Backend:** Python 3.13, FastAPI, SQLAlchemy (SQLite isolated test DB)
- **Workload:** Bounded synthetic dataset in `backend/tests/test_phase11_hardening.py` (200 normalized security events)

## Measured Assertions
- `GET /api/v1/soc/summary?range=24h` (5 sequential requests, 200 events): asserted `< 2000ms` avg latency — **PASS**
- `POST /api/v1/hunting/search` (filtered `severity=equals:high`, 40 matches / 200 events): asserted `< 2000ms` latency — **PASS**
- **Error rate:** `0%`

## Scalability Architecture & Known Limitations
- **Pagination:** Enforced on events, alerts, incidents, hunting, entities, timeline, assets, and vulnerabilities.
- **Query guardrails:** Hunting caps filters (`10`), `in` list size (`25`), page size (`100`), CSV export (`500` rows); imports cap at `250` rows.
- **Graph guardrails:** Entity BFS traversal caps depth (`3`) and node count (`60`).
- **Single-process components:** `SocEventBroker` (SSE) and in-memory rate limiters are designed for single-worker deployments. Multi-worker production deployments should back these with Redis / reverse-proxy rate limiting.
- **Live PostgreSQL benchmarks:** Pending execution against a dedicated PostgreSQL 16 test database.
