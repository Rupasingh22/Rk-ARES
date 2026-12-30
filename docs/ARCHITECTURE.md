# RK-ARES Architecture

## 1. Authentication & Authorization Flow
```mermaid
sequenceDiagram
    participant U as User Browser
    participant API as FastAPI
    participant DB as PostgreSQL
    U->>API: POST /api/v1/auth/login (email, password)
    API->>DB: Verify Argon2id hash & create AuthSession
    API-->>U: Set HttpOnly JWT + CSRF cookie
    U->>API: POST /api/v1/... + X-CSRF-Token header
    API->>API: Validate JWT (iss, aud, exp, jti, tid) + CSRF
    API->>DB: Check AuthSession active + RBAC require_permission()
    API-->>U: Tenant-scoped response
```

## 2. Event Ingestion → Detection → SOAR Pipeline
```mermaid
flowchart LR
    E["SecurityEvent"] --> D["DetectionRule Engine"]
    D --> A["SecurityAlert (Deduplicated)"]
    A --> TI["ThreatIndicator Correlation"]
    A --> R["Deterministic RiskScore (0-100)"]
    A --> I["SecurityIncident"]
    I --> PB["SOAR Playbook"]
    PB --> AP["ApprovalRequest (SoD)"]
    AP --> RA["ResponseAction (Audited)"]
```

## 3. Bounded AI Investigation Pipeline
```mermaid
flowchart TD
    S["Scope (Alert/Incident/IOC/Entity/Hunt)"] --> C["Collect Authorized Evidence"]
    C --> RED["Redact Secrets & Neutralize Injection"]
    RED --> TOOL["10 Read-Only Allowlisted Tools"]
    TOOL --> SYN["Optional AI Provider (Structured JSON)"]
    SYN --> F["Facts vs AI Hypotheses"]
    F --> REV["Human Analyst Review"]
```
