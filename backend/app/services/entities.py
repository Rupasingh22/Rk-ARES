"""Phase 8 Entity Intelligence & Relationship Explorer service.

Extracts real observed entities (IPs, domains, users, hostnames, processes, file
hashes, threat indicators) from existing tenant-scoped security data, builds
observed relationships, and serves bounded BFS relationship graphs that clearly
distinguish observed edges from AI-generated hypotheses.
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models import (
    IncidentAlert,
    RiskScore,
    SecurityAlert,
    SecurityEntity,
    SecurityEvent,
    SecurityIncident,
    EntityRelationship,
    ThreatIndicator,
)

MAX_GRAPH_DEPTH = 3
MAX_GRAPH_NODES = 60
SUPPORTED_ENTITY_TYPES: frozenset[str] = frozenset(
    {"ip", "domain", "user", "hostname", "process", "hash", "indicator"}
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _ensure_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return _utcnow()
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _upsert_entity(
    db: Session,
    *,
    tenant_id: str,
    entity_type: str,
    value: str,
    seen_at: datetime,
    cache: dict[tuple[str, str], SecurityEntity],
    risk_score: int | None = None,
) -> SecurityEntity:
    clean_val = value.strip()[:512]
    key = (entity_type, clean_val)
    existing = cache.get(key)
    seen = _ensure_utc(seen_at)
    if existing is None:
        existing = db.scalar(
            select(SecurityEntity).where(
                SecurityEntity.tenant_id == tenant_id,
                SecurityEntity.entity_type == entity_type,
                SecurityEntity.value == clean_val,
            )
        )
    if existing is None:
        existing = SecurityEntity(
            tenant_id=tenant_id,
            entity_type=entity_type,
            value=clean_val,
            display_name=clean_val[:255],
            risk_score=risk_score,
            first_seen_at=seen,
            last_seen_at=seen,
            metadata_json={},
        )
        db.add(existing)
        db.flush()
    else:
        if seen < _ensure_utc(existing.first_seen_at):
            existing.first_seen_at = seen
        if seen > _ensure_utc(existing.last_seen_at):
            existing.last_seen_at = seen
        if risk_score is not None and (existing.risk_score is None or risk_score > existing.risk_score):
            existing.risk_score = risk_score
    cache[key] = existing
    return existing


def _upsert_edge(
    db: Session,
    *,
    tenant_id: str,
    src: SecurityEntity,
    tgt: SecurityEntity,
    rel_type: str,
    source_record_type: str,
    source_record_id: str | None,
    seen_at: datetime,
    edge_cache: set[tuple[str, str, str]],
) -> bool:
    if src.id == tgt.id:
        return False
    edge_key = (src.id, tgt.id, rel_type)
    if edge_key in edge_cache:
        return False
    existing = db.scalar(
        select(EntityRelationship).where(
            EntityRelationship.tenant_id == tenant_id,
            EntityRelationship.source_entity_id == src.id,
            EntityRelationship.target_entity_id == tgt.id,
            EntityRelationship.relationship_type == rel_type,
        )
    )
    seen = _ensure_utc(seen_at)
    if existing is None:
        db.add(
            EntityRelationship(
                tenant_id=tenant_id,
                source_entity_id=src.id,
                target_entity_id=tgt.id,
                relationship_type=rel_type,
                source_record_type=source_record_type,
                source_record_id=source_record_id,
                confidence=100,
                is_hypothesis=False,
                first_seen_at=seen,
                last_seen_at=seen,
            )
        )
        edge_cache.add(edge_key)
        return True
    if seen > _ensure_utc(existing.last_seen_at):
        existing.last_seen_at = seen
    edge_cache.add(edge_key)
    return False


def sync_entities_from_records(
    db: Session, *, tenant_id: str, max_events: int = 500, max_alerts: int = 500
) -> dict[str, int]:
    """Derive and persist real entities & observed relationships from existing DB records."""
    entity_cache: dict[tuple[str, str], SecurityEntity] = {}
    edge_cache: set[tuple[str, str, str]] = set()
    edges_created = 0

    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.tenant_id == tenant_id)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(max_events)
        )
    )
    for evt in events:
        ts = _ensure_utc(evt.event_timestamp)
        src_ip_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="ip", value=evt.source_ip, seen_at=ts, cache=entity_cache)
            if evt.source_ip
            else None
        )
        dst_ip_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="ip", value=evt.destination_ip, seen_at=ts, cache=entity_cache)
            if evt.destination_ip
            else None
        )
        host_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="hostname", value=evt.hostname, seen_at=ts, cache=entity_cache)
            if evt.hostname
            else None
        )
        user_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="user", value=evt.username, seen_at=ts, cache=entity_cache)
            if evt.username
            else None
        )

        # Extract optional process / hash / domain from normalized_payload if present
        norm = evt.normalized_payload or {}
        proc_val = norm.get("process_name") or norm.get("process")
        proc_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="process", value=str(proc_val), seen_at=ts, cache=entity_cache)
            if isinstance(proc_val, str) and proc_val.strip()
            else None
        )
        hash_val = norm.get("file_hash") or norm.get("sha256")
        hash_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="hash", value=str(hash_val), seen_at=ts, cache=entity_cache)
            if isinstance(hash_val, str) and hash_val.strip()
            else None
        )
        dom_val = norm.get("domain")
        dom_ent = (
            _upsert_entity(db, tenant_id=tenant_id, entity_type="domain", value=str(dom_val), seen_at=ts, cache=entity_cache)
            if isinstance(dom_val, str) and dom_val.strip()
            else None
        )

        if src_ip_ent and dst_ip_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=src_ip_ent, tgt=dst_ip_ent, rel_type="communicated_with", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if user_ent and host_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=user_ent, tgt=host_ent, rel_type="accessed_host", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if src_ip_ent and host_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=src_ip_ent, tgt=host_ent, rel_type="connected_to", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if src_ip_ent and user_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=src_ip_ent, tgt=user_ent, rel_type="originated_activity", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if host_ent and proc_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=host_ent, tgt=proc_ent, rel_type="executed_process", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if proc_ent and hash_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=proc_ent, tgt=hash_ent, rel_type="has_hash", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))
        if host_ent and dom_ent:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=host_ent, tgt=dom_ent, rel_type="queried_domain", source_record_type="event", source_record_id=evt.id, seen_at=ts, edge_cache=edge_cache))

    # Alerts + risk scores
    alerts = list(
        db.scalars(
            select(SecurityAlert)
            .where(SecurityAlert.tenant_id == tenant_id)
            .order_by(SecurityAlert.detected_at.desc())
            .limit(max_alerts)
        )
    )
    risk_by_alert = {
        rs.alert_id: rs.score
        for rs in db.scalars(select(RiskScore).where(RiskScore.tenant_id == tenant_id))
    }
    for alert in alerts:
        ts = _ensure_utc(alert.detected_at)
        rscore = risk_by_alert.get(alert.id)
        ip_e = _upsert_entity(db, tenant_id=tenant_id, entity_type="ip", value=alert.source_ip, seen_at=ts, cache=entity_cache, risk_score=rscore) if alert.source_ip else None
        h_e = _upsert_entity(db, tenant_id=tenant_id, entity_type="hostname", value=alert.hostname, seen_at=ts, cache=entity_cache, risk_score=rscore) if alert.hostname else None
        u_e = _upsert_entity(db, tenant_id=tenant_id, entity_type="user", value=alert.username, seen_at=ts, cache=entity_cache, risk_score=rscore) if alert.username else None
        if ip_e and h_e:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=ip_e, tgt=h_e, rel_type="alert_co_occurred", source_record_type="alert", source_record_id=alert.id, seen_at=ts, edge_cache=edge_cache))
        if u_e and h_e:
            edges_created += int(_upsert_edge(db, tenant_id=tenant_id, src=u_e, tgt=h_e, rel_type="alert_co_occurred", source_record_type="alert", source_record_id=alert.id, seen_at=ts, edge_cache=edge_cache))

    # Threat Indicators
    indicators = list(
        db.scalars(
            select(ThreatIndicator).where(ThreatIndicator.tenant_id == tenant_id).limit(500)
        )
    )
    for ind in indicators:
        mapped_type = ind.indicator_type if ind.indicator_type in SUPPORTED_ENTITY_TYPES else "indicator"
        _upsert_entity(
            db,
            tenant_id=tenant_id,
            entity_type=mapped_type,
            value=ind.value,
            seen_at=_ensure_utc(ind.last_seen_at),
            cache=entity_cache,
            risk_score=ind.confidence,
        )

    db.commit()
    return {
        "entities_processed": len(entity_cache),
        "edges_created": edges_created,
    }


def list_entities(
    db: Session,
    *,
    tenant_id: str,
    entity_type: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[SecurityEntity], int]:
    preds = [SecurityEntity.tenant_id == tenant_id]
    if entity_type and entity_type != "all":
        preds.append(SecurityEntity.entity_type == entity_type)
    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        preds.append(SecurityEntity.value.ilike(f"%{escaped}%", escape="\\"))

    safe_page = max(1, page)
    safe_size = min(max(1, page_size), 100)
    total = int(db.scalar(select(func.count(SecurityEntity.id)).where(*preds)) or 0)
    items = list(
        db.scalars(
            select(SecurityEntity)
            .where(*preds)
            .order_by(SecurityEntity.last_seen_at.desc())
            .offset((safe_page - 1) * safe_size)
            .limit(safe_size)
        )
    )
    return items, total


def get_entity_detail(db: Session, *, tenant_id: str, entity_id: str) -> dict[str, object] | None:
    entity = db.scalar(
        select(SecurityEntity).where(
            SecurityEntity.id == entity_id,
            SecurityEntity.tenant_id == tenant_id,
        )
    )
    if not entity:
        return None

    val = entity.value
    # Related events
    evt_preds = [SecurityEvent.tenant_id == tenant_id]
    if entity.entity_type == "ip":
        evt_preds.append(or_(SecurityEvent.source_ip == val, SecurityEvent.destination_ip == val))
    elif entity.entity_type == "hostname":
        evt_preds.append(SecurityEvent.hostname == val)
    elif entity.entity_type == "user":
        evt_preds.append(SecurityEvent.username == val)
    else:
        evt_preds.append(SecurityEvent.asset_reference == val)

    related_events = list(
        db.scalars(
            select(SecurityEvent)
            .where(*evt_preds)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(25)
        )
    )

    # Related alerts
    al_preds = [SecurityAlert.tenant_id == tenant_id]
    if entity.entity_type == "ip":
        al_preds.append(SecurityAlert.source_ip == val)
    elif entity.entity_type == "hostname":
        al_preds.append(SecurityAlert.hostname == val)
    elif entity.entity_type == "user":
        al_preds.append(SecurityAlert.username == val)
    else:
        al_preds.append(SecurityAlert.asset_reference == val)

    related_alerts = list(
        db.scalars(
            select(SecurityAlert)
            .where(*al_preds)
            .order_by(SecurityAlert.detected_at.desc())
            .limit(25)
        )
    )

    # Related incidents via linked alerts
    alert_ids = [a.id for a in related_alerts]
    related_incidents: list[SecurityIncident] = []
    if alert_ids:
        inc_ids = list(
            db.scalars(
                select(func.distinct(IncidentAlert.incident_id)).where(
                    IncidentAlert.tenant_id == tenant_id,
                    IncidentAlert.alert_id.in_(alert_ids),
                )
            )
        )
        if inc_ids:
            related_incidents = list(
                db.scalars(
                    select(SecurityIncident).where(
                        SecurityIncident.tenant_id == tenant_id,
                        SecurityIncident.id.in_(inc_ids),
                    )
                )
            )

    # Associated threat indicators
    indicators = list(
        db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.tenant_id == tenant_id,
                ThreatIndicator.value == val,
            )
        )
    )

    # Relationship history
    rels = list(
        db.scalars(
            select(EntityRelationship)
            .where(
                EntityRelationship.tenant_id == tenant_id,
                or_(
                    EntityRelationship.source_entity_id == entity.id,
                    EntityRelationship.target_entity_id == entity.id,
                ),
            )
            .order_by(EntityRelationship.last_seen_at.desc())
            .limit(50)
        )
    )
    neighbor_ids = {
        r.target_entity_id if r.source_entity_id == entity.id else r.source_entity_id
        for r in rels
    }
    neighbors = {
        e.id: e
        for e in db.scalars(
            select(SecurityEntity).where(
                SecurityEntity.tenant_id == tenant_id,
                SecurityEntity.id.in_(neighbor_ids) if neighbor_ids else False,
            )
        )
    }

    return {
        "entity": {
            "id": entity.id,
            "entity_type": entity.entity_type,
            "value": entity.value,
            "display_name": entity.display_name,
            "risk_score": entity.risk_score,
            "first_seen_at": _ensure_utc(entity.first_seen_at).isoformat(),
            "last_seen_at": _ensure_utc(entity.last_seen_at).isoformat(),
        },
        "related_events": [
            {
                "id": e.id,
                "event_id": e.event_id,
                "severity": e.severity,
                "event_category": e.event_category,
                "event_type": e.event_type,
                "source": e.source,
                "timestamp": _ensure_utc(e.event_timestamp).isoformat(),
            }
            for e in related_events
        ],
        "related_alerts": [
            {
                "id": a.id,
                "alert_code": a.alert_code,
                "title": a.title,
                "severity": a.severity,
                "status": a.status,
                "rule_name": a.rule_name,
                "detected_at": _ensure_utc(a.detected_at).isoformat(),
            }
            for a in related_alerts
        ],
        "related_incidents": [
            {
                "id": i.id,
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "status": i.status,
                "created_at": _ensure_utc(i.created_at).isoformat(),
            }
            for i in related_incidents
        ],
        "threat_indicators": [
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "severity": ind.severity,
                "confidence": ind.confidence,
                "source": ind.source,
                "is_active": ind.is_active,
            }
            for ind in indicators
        ],
        "relationships": [
            {
                "id": r.id,
                "relationship_type": r.relationship_type,
                "direction": "outbound" if r.source_entity_id == entity.id else "inbound",
                "other_entity_id": r.target_entity_id if r.source_entity_id == entity.id else r.source_entity_id,
                "other_entity_value": (
                    neighbors[r.target_entity_id].value
                    if r.source_entity_id == entity.id and r.target_entity_id in neighbors
                    else neighbors[r.source_entity_id].value
                    if r.source_entity_id in neighbors
                    else "unknown"
                ),
                "other_entity_type": (
                    neighbors[r.target_entity_id].entity_type
                    if r.source_entity_id == entity.id and r.target_entity_id in neighbors
                    else neighbors[r.source_entity_id].entity_type
                    if r.source_entity_id in neighbors
                    else "unknown"
                ),
                "source_record_type": r.source_record_type,
                "is_hypothesis": r.is_hypothesis,
                "confidence": r.confidence,
                "last_seen_at": _ensure_utc(r.last_seen_at).isoformat(),
            }
            for r in rels
        ],
    }


def get_entity_graph(
    db: Session,
    *,
    tenant_id: str,
    entity_id: str,
    depth: int = 2,
    max_nodes: int = 40,
) -> dict[str, object] | None:
    """Return a bounded BFS relationship graph of real observed edges."""
    root = db.scalar(
        select(SecurityEntity).where(
            SecurityEntity.id == entity_id,
            SecurityEntity.tenant_id == tenant_id,
        )
    )
    if not root:
        return None

    safe_depth = min(max(1, depth), MAX_GRAPH_DEPTH)
    safe_max = min(max(5, max_nodes), MAX_GRAPH_NODES)

    visited_nodes: dict[str, SecurityEntity] = {root.id: root}
    edges_seen: dict[str, EntityRelationship] = {}
    queue: deque[tuple[str, int]] = deque([(root.id, 0)])

    while queue and len(visited_nodes) < safe_max:
        current_id, cur_depth = queue.popleft()
        if cur_depth >= safe_depth:
            continue
        rels = list(
            db.scalars(
                select(EntityRelationship)
                .where(
                    EntityRelationship.tenant_id == tenant_id,
                    or_(
                        EntityRelationship.source_entity_id == current_id,
                        EntityRelationship.target_entity_id == current_id,
                    ),
                )
                .limit(25)
            )
        )
        candidate_ids: list[str] = []
        for rel in rels:
            other = rel.target_entity_id if rel.source_entity_id == current_id else rel.source_entity_id
            if other not in visited_nodes and len(visited_nodes) + len(candidate_ids) < safe_max:
                candidate_ids.append(other)
            if rel.id not in edges_seen:
                edges_seen[rel.id] = rel

        if candidate_ids:
            neighbors = list(
                db.scalars(
                    select(SecurityEntity).where(
                        SecurityEntity.tenant_id == tenant_id,
                        SecurityEntity.id.in_(candidate_ids),
                    )
                )
            )
            for nb in neighbors:
                if nb.id not in visited_nodes and len(visited_nodes) < safe_max:
                    visited_nodes[nb.id] = nb
                    queue.append((nb.id, cur_depth + 1))

    nodes = [
        {
            "id": e.id,
            "entity_type": e.entity_type,
            "value": e.value,
            "label": e.display_name or e.value,
            "risk_score": e.risk_score,
            "is_root": e.id == root.id,
        }
        for e in visited_nodes.values()
    ]
    edges = [
        {
            "id": r.id,
            "source": r.source_entity_id,
            "target": r.target_entity_id,
            "relationship_type": r.relationship_type,
            "source_record_type": r.source_record_type,
            "is_hypothesis": r.is_hypothesis,
            "confidence": r.confidence,
        }
        for r in edges_seen.values()
        if r.source_entity_id in visited_nodes and r.target_entity_id in visited_nodes
    ]

    return {
        "root_entity_id": root.id,
        "depth": safe_depth,
        "max_nodes": safe_max,
        "truncated": len(visited_nodes) >= safe_max,
        "nodes": nodes,
        "edges": edges,
    }
