"""Phase 8 MITRE ATT&CK Coverage Mapping service.

Uses a versioned, documented local subset of real MITRE ATT&CK Enterprise v14
tactics and techniques. Does NOT invent technique identifiers and does NOT
claim complete ATT&CK coverage.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AttackTechniqueMapping,
    DetectionRule,
    SecurityAlert,
    SecurityIncident,
)

ATTACK_CATALOG_VERSION = "MITRE ATT&CK Enterprise v14 (Validated Curated Subset)"

ATTACK_TACTICS: tuple[dict[str, str], ...] = (
    {"id": "TA0001", "name": "Initial Access"},
    {"id": "TA0002", "name": "Execution"},
    {"id": "TA0003", "name": "Persistence"},
    {"id": "TA0004", "name": "Privilege Escalation"},
    {"id": "TA0005", "name": "Defense Evasion"},
    {"id": "TA0006", "name": "Credential Access"},
    {"id": "TA0007", "name": "Discovery"},
    {"id": "TA0008", "name": "Lateral Movement"},
    {"id": "TA0009", "name": "Collection"},
    {"id": "TA0011", "name": "Command and Control"},
    {"id": "TA0010", "name": "Exfiltration"},
    {"id": "TA0040", "name": "Impact"},
)

ATTACK_TECHNIQUES: tuple[dict[str, object], ...] = (
    {"id": "T1566", "tactic_id": "TA0001", "name": "Phishing", "sub_techniques": ["T1566.001", "T1566.002"]},
    {"id": "T1190", "tactic_id": "TA0001", "name": "Exploit Public-Facing Application", "sub_techniques": []},
    {"id": "T1078", "tactic_id": "TA0001", "name": "Valid Accounts", "sub_techniques": ["T1078.001", "T1078.004"]},
    {"id": "T1059", "tactic_id": "TA0002", "name": "Command and Scripting Interpreter", "sub_techniques": ["T1059.001", "T1059.003", "T1059.004"]},
    {"id": "T1204", "tactic_id": "TA0002", "name": "User Execution", "sub_techniques": ["T1204.002"]},
    {"id": "T1053", "tactic_id": "TA0003", "name": "Scheduled Task/Job", "sub_techniques": ["T1053.005"]},
    {"id": "T1136", "tactic_id": "TA0003", "name": "Create Account", "sub_techniques": ["T1136.001", "T1136.003"]},
    {"id": "T1548", "tactic_id": "TA0004", "name": "Abuse Elevation Control Mechanism", "sub_techniques": ["T1548.002"]},
    {"id": "T1562", "tactic_id": "TA0005", "name": "Impair Defenses", "sub_techniques": ["T1562.001"]},
    {"id": "T1070", "tactic_id": "TA0005", "name": "Indicator Removal", "sub_techniques": ["T1070.001"]},
    {"id": "T1110", "tactic_id": "TA0006", "name": "Brute Force", "sub_techniques": ["T1110.001", "T1110.003", "T1110.004"]},
    {"id": "T1003", "tactic_id": "TA0006", "name": "OS Credential Dumping", "sub_techniques": ["T1003.001"]},
    {"id": "T1046", "tactic_id": "TA0007", "name": "Network Service Discovery", "sub_techniques": []},
    {"id": "T1087", "tactic_id": "TA0007", "name": "Account Discovery", "sub_techniques": []},
    {"id": "T1021", "tactic_id": "TA0008", "name": "Remote Services", "sub_techniques": ["T1021.001", "T1021.002"]},
    {"id": "T1005", "tactic_id": "TA0009", "name": "Data from Local System", "sub_techniques": []},
    {"id": "T1071", "tactic_id": "TA0011", "name": "Application Layer Protocol", "sub_techniques": ["T1071.001", "T1071.004"]},
    {"id": "T1041", "tactic_id": "TA0010", "name": "Exfiltration Over C2 Channel", "sub_techniques": []},
    {"id": "T1048", "tactic_id": "TA0010", "name": "Exfiltration Over Alternative Protocol", "sub_techniques": []},
    {"id": "T1486", "tactic_id": "TA0040", "name": "Data Encrypted for Impact", "sub_techniques": []},
    {"id": "T1498", "tactic_id": "TA0040", "name": "Network Denial of Service", "sub_techniques": []},
)

TECHNIQUE_BY_ID: dict[str, dict[str, object]] = {str(t["id"]): t for t in ATTACK_TECHNIQUES}
TACTIC_BY_ID: dict[str, dict[str, str]] = {t["id"]: t for t in ATTACK_TACTICS}


def _normalize_technique(raw: str | None) -> tuple[str | None, str | None]:
    """Return (base_technique_id, sub_technique_id) if valid in the catalog."""
    if not raw:
        return None, None
    cleaned = raw.strip().upper()
    base = cleaned.split(".")[0]
    spec = TECHNIQUE_BY_ID.get(base)
    if not spec:
        return None, None
    if "." in cleaned:
        subs = spec.get("sub_techniques", [])
        if isinstance(subs, list) and cleaned in subs:
            return base, cleaned
        return base, None
    return base, None


def get_attack_catalog() -> dict[str, object]:
    return {
        "version": ATTACK_CATALOG_VERSION,
        "scope_note": (
            "This is a curated, validated subset of MITRE ATT&CK Enterprise v14 "
            "techniques used for SOC coverage tracking. It does not represent the "
            "complete ATT&CK matrix."
        ),
        "tactics": list(ATTACK_TACTICS),
        "techniques": list(ATTACK_TECHNIQUES),
    }


def upsert_technique_mapping(
    db: Session,
    *,
    tenant_id: str,
    entity_type: str,
    entity_id: str,
    technique_id: str,
) -> AttackTechniqueMapping:
    if entity_type not in ("rule", "alert", "incident"):
        raise ValueError("entity_type must be 'rule', 'alert', or 'incident'.")
    base_id, sub_id = _normalize_technique(technique_id)
    if not base_id:
        raise ValueError(f"Technique ID '{technique_id}' is not in the validated ATT&CK catalog.")
    tactic_id = str(TECHNIQUE_BY_ID[base_id]["tactic_id"])

    existing = db.scalar(
        select(AttackTechniqueMapping).where(
            AttackTechniqueMapping.tenant_id == tenant_id,
            AttackTechniqueMapping.entity_type == entity_type,
            AttackTechniqueMapping.entity_id == entity_id,
            AttackTechniqueMapping.technique_id == base_id,
        )
    )
    if existing:
        existing.sub_technique_id = sub_id
        existing.tactic_id = tactic_id
        db.commit()
        db.refresh(existing)
        return existing

    mapping = AttackTechniqueMapping(
        tenant_id=tenant_id,
        entity_type=entity_type,
        entity_id=entity_id,
        tactic_id=tactic_id,
        technique_id=base_id,
        sub_technique_id=sub_id,
        created_at=datetime.now(timezone.utc),
    )
    db.add(mapping)
    db.commit()
    db.refresh(mapping)
    return mapping


def get_attack_coverage(db: Session, *, tenant_id: str) -> dict[str, object]:
    """Compute configured coverage, observed activity, coverage gaps, and unmapped rules."""
    rules = list(db.scalars(select(DetectionRule).where(DetectionRule.tenant_id == tenant_id)))
    alerts = list(db.scalars(select(SecurityAlert).where(SecurityAlert.tenant_id == tenant_id)))
    incidents = list(db.scalars(select(SecurityIncident).where(SecurityIncident.tenant_id == tenant_id)))
    explicit_mappings = list(
        db.scalars(
            select(AttackTechniqueMapping).where(AttackTechniqueMapping.tenant_id == tenant_id)
        )
    )

    rules_by_tech: dict[str, list[str]] = defaultdict(list)
    alerts_by_tech: dict[str, int] = defaultdict(int)
    incidents_by_tech: dict[str, int] = defaultdict(int)
    unmapped_rules: list[dict[str, object]] = []
    mapped_rule_ids: set[str] = set()

    for r in rules:
        base_id, _sub = _normalize_technique(r.mitre_technique)
        if base_id:
            rules_by_tech[base_id].append(r.rule_code)
            mapped_rule_ids.add(r.id)

    for a in alerts:
        base_id, _sub = _normalize_technique(a.mitre_technique)
        if base_id:
            alerts_by_tech[base_id] += 1

    # Incorporate explicit AttackTechniqueMapping entries
    rule_code_by_id = {r.id: r.rule_code for r in rules}
    incident_ids_valid = {i.id for i in incidents}
    for m in explicit_mappings:
        if m.technique_id not in TECHNIQUE_BY_ID:
            continue
        if m.entity_type == "rule":
            code = rule_code_by_id.get(m.entity_id, m.entity_id)
            if code not in rules_by_tech[m.technique_id]:
                rules_by_tech[m.technique_id].append(code)
            mapped_rule_ids.add(m.entity_id)
        elif m.entity_type == "alert":
            alerts_by_tech[m.technique_id] += 1
        elif m.entity_type == "incident" and m.entity_id in incident_ids_valid:
            incidents_by_tech[m.technique_id] += 1

    for r in rules:
        if r.id not in mapped_rule_ids:
            unmapped_rules.append(
                {
                    "id": r.id,
                    "rule_code": r.rule_code,
                    "name": r.name,
                    "category": r.category,
                    "raw_mitre_technique": r.mitre_technique,
                    "is_enabled": r.is_enabled,
                }
            )

    tactics_out: list[dict[str, object]] = []
    covered_count = 0
    observed_count = 0
    for tactic in ATTACK_TACTICS:
        tid = tactic["id"]
        tech_items: list[dict[str, object]] = []
        for tech in ATTACK_TECHNIQUES:
            if tech["tactic_id"] != tid:
                continue
            tech_id = str(tech["id"])
            rc = len(rules_by_tech.get(tech_id, []))
            ac = alerts_by_tech.get(tech_id, 0)
            ic = incidents_by_tech.get(tech_id, 0)
            if rc > 0:
                covered_count += 1
            if ac > 0 or ic > 0:
                observed_count += 1
            tech_items.append(
                {
                    "technique_id": tech_id,
                    "name": tech["name"],
                    "sub_techniques": tech["sub_techniques"],
                    "configured_rule_count": rc,
                    "configured_rules": rules_by_tech.get(tech_id, []),
                    "observed_alert_count": ac,
                    "observed_incident_count": ic,
                    "status": (
                        "covered_and_observed"
                        if (rc > 0 and (ac > 0 or ic > 0))
                        else "covered"
                        if rc > 0
                        else "observed_gap"
                        if (ac > 0 or ic > 0)
                        else "gap"
                    ),
                }
            )
        tactics_out.append(
            {
                "tactic_id": tid,
                "name": tactic["name"],
                "techniques": tech_items,
            }
        )

    total_techniques = len(ATTACK_TECHNIQUES)
    return {
        "catalog_version": ATTACK_CATALOG_VERSION,
        "scope_note": (
            "Coverage percentages reflect ONLY the validated local subset of "
            f"{total_techniques} ATT&CK techniques, not the full Enterprise matrix."
        ),
        "summary": {
            "total_catalog_techniques": total_techniques,
            "configured_covered_techniques": covered_count,
            "observed_active_techniques": observed_count,
            "coverage_gaps": total_techniques - covered_count,
            "subset_coverage_pct": round((covered_count / total_techniques) * 100, 1) if total_techniques else 0.0,
            "unmapped_rules_count": len(unmapped_rules),
        },
        "tactics": tactics_out,
        "unmapped_rules": unmapped_rules,
    }
