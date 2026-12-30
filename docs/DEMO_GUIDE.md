# RK-ARES Demo Guide

## Synthetic Scenario: Brute-Force Escalation to Posture Remediation
1. Ingest synthetic failed SSH login events targeting `srv-web-01` from `198.51.100.42` (RFC 5737 documentation IP).
2. Run detection rules to generate a deduplicated `SecurityAlert`.
3. Open **Threat Intel** and correlate `198.51.100.42`.
4. Open **AI Investigations** and launch an investigation from the alert to collect evidence and produce findings/recommendations.
5. Escalate to a **Security Incident** and trigger a **SOAR Playbook** requiring human approval.
6. Run **Passive Discovery** on `/assets` to surface `srv-web-01` as a candidate and approve it.
7. Register a synthetic vulnerability and recalculate **Exposure Scores** on `/exposure`.
8. Create and verify a **Remediation Task** with evidence on `/remediation`.
9. Review the updated KPIs on the **Executive Posture Dashboard** (`/posture`).
