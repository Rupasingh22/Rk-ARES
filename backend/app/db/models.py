from datetime import datetime, timezone
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_users_tenant_email"),
        UniqueConstraint("id", "tenant_id", name="uq_users_id_tenant"),
        Index("ix_users_tenant_active", "tenant_id", "is_active"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    tenant: Mapped[Tenant] = relationship("Tenant")
    user_roles: Mapped[list["UserRole"]] = relationship(
        "UserRole", back_populates="user", cascade="all, delete-orphan"
    )


class Role(Base):
    __tablename__ = "roles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_roles_tenant_name"),
        UniqueConstraint("id", "tenant_id", name="uq_roles_id_tenant"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    role_permissions: Mapped[list["RolePermission"]] = relationship(
        "RolePermission", back_populates="role", cascade="all, delete-orphan"
    )


class Permission(Base):
    __tablename__ = "permissions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    code: Mapped[str] = mapped_column(String(80), nullable=False, unique=True, index=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

class UserRole(Base):
    """Tenant-scoped role assignment with composite FKs preventing cross-tenant links."""

    __tablename__ = "user_roles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "user_id", "role_id", name="uq_user_roles_tenant_user_role"),
        ForeignKeyConstraint(
            ["user_id", "tenant_id"],
            ["users.id", "users.tenant_id"],
            name="fk_user_roles_user_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["role_id", "tenant_id"],
            ["roles.id", "roles.tenant_id"],
            name="fk_user_roles_role_tenant",
            ondelete="CASCADE",
        ),
        Index("ix_user_roles_tenant_user", "tenant_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    role_id: Mapped[str] = mapped_column(String(36), nullable=False, index=True)
    assigned_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    user: Mapped[User] = relationship(
        "User",
        back_populates="user_roles",
        foreign_keys=[user_id, tenant_id],
        overlaps="role",
    )
    role: Mapped[Role] = relationship(
        "Role",
        foreign_keys=[role_id, tenant_id],
        overlaps="user,user_roles",
    )


class RolePermission(Base):
    __tablename__ = "role_permissions"
    __table_args__ = (
        UniqueConstraint("role_id", "permission_id", name="uq_role_permissions_pair"),
        Index("ix_role_permissions_role", "role_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    role_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    permission_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("permissions.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    role: Mapped[Role] = relationship("Role", back_populates="role_permissions")
    permission: Mapped[Permission] = relationship("Permission")


class AuthSession(Base):
    """Server-side authenticated session for revocation (logout) and CSRF binding."""

    __tablename__ = "auth_sessions"
    __table_args__ = (
        Index("ix_auth_sessions_user_active", "user_id", "revoked_at"),
        Index("ix_auth_sessions_tenant_exp", "tenant_id", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    csrf_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditRecord(Base):
    """Append-only tenant-scoped audit trail."""

    __tablename__ = "audit_records"
    __table_args__ = (
        Index("ix_audit_records_tenant_ts", "tenant_id", "timestamp"),
        Index("ix_audit_records_action", "tenant_id", "action"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    target_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    detail: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )


class TenantInvitation(Base):
    """Single-use, expiring invitation for controlled tenant registration."""

    __tablename__ = "tenant_invitations"
    __table_args__ = (
        Index("ix_tenant_invitations_tenant_exp", "tenant_id", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    email_restriction: Mapped[str | None] = mapped_column(String(255), nullable=True)
    default_role_name: Mapped[str] = mapped_column(
        String(80), nullable=False, default="Auditor / Read-only Reviewer"
    )
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    used_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    tenant: Mapped[Tenant] = relationship("Tenant")


class SecurityEvent(Base):
    """Tenant-scoped ingested and normalized security event (Phase 4 synthetic events)."""

    __tablename__ = "security_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "event_id", name="uq_security_events_tenant_event_id"),
        UniqueConstraint("tenant_id", "dedup_hash", name="uq_security_events_tenant_dedup"),
        Index("ix_security_events_tenant_ts", "tenant_id", "event_timestamp"),
        Index("ix_security_events_tenant_sev", "tenant_id", "severity"),
        Index("ix_security_events_tenant_cat", "tenant_id", "event_category"),
        Index("ix_security_events_tenant_src", "tenant_id", "source"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    event_id: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(String(80), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    ingestion_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(120), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    asset_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
    raw_payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    normalized_payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    processing_status: Mapped[str] = mapped_column(String(32), nullable=False, default="normalized")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class DetectionRule(Base):
    """Tenant-scoped configurable rule for deterministic security event detection (Phase 5)."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        UniqueConstraint("tenant_id", "rule_code", name="uq_detection_rules_tenant_code"),
        UniqueConstraint("id", "tenant_id", name="uq_detection_rules_id_tenant"),
        Index("ix_detection_rules_tenant_enabled", "tenant_id", "is_enabled"),
        Index("ix_detection_rules_tenant_sev", "tenant_id", "severity"),
        Index("ix_detection_rules_tenant_cat", "tenant_id", "category"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    rule_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False, default="threshold")
    conditions: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    threshold_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    time_window_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    mitre_tactic: Mapped[str | None] = mapped_column(String(80), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class DetectionRun(Base):
    """Execution history record for detection engine evaluations."""

    __tablename__ = "detection_runs"
    __table_args__ = (
        Index("ix_detection_runs_tenant_started", "tenant_id", "started_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False, default="manual_batch")
    rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    events_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rules_evaluated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alerts_created: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alerts_deduplicated: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    error_message: Mapped[str | None] = mapped_column(String(255), nullable=True)
    triggered_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityAlert(Base):
    """Tenant-scoped security alert generated by detection rule matches (Phase 5)."""

    __tablename__ = "security_alerts"
    __table_args__ = (
        UniqueConstraint("tenant_id", "alert_code", name="uq_security_alerts_tenant_code"),
        Index("ix_security_alerts_tenant_status", "tenant_id", "status"),
        Index("ix_security_alerts_tenant_sev", "tenant_id", "severity"),
        Index("ix_security_alerts_tenant_detected", "tenant_id", "detected_at"),
        Index("ix_security_alerts_tenant_dedup", "tenant_id", "dedup_key"),
        Index("ix_security_alerts_tenant_assignee", "tenant_id", "assigned_to_user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    alert_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    rule_name: Mapped[str] = mapped_column(String(160), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new")
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str | None] = mapped_column(String(80), nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(120), nullable=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    asset_reference: Mapped[str | None] = mapped_column(String(160), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(32), nullable=True)
    remediation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    alert_events: Mapped[list["AlertEvent"]] = relationship(
        "AlertEvent", back_populates="alert", cascade="all, delete-orphan"
    )
    notes: Mapped[list["AlertNote"]] = relationship(
        "AlertNote", back_populates="alert", cascade="all, delete-orphan"
    )
    history: Mapped[list["AlertHistory"]] = relationship(
        "AlertHistory", back_populates="alert", cascade="all, delete-orphan"
    )


class AlertEvent(Base):
    """Association linking security alerts to triggering normalized security events."""

    __tablename__ = "alert_events"
    __table_args__ = (
        UniqueConstraint("alert_id", "security_event_id", name="uq_alert_events_pair"),
        Index("ix_alert_events_tenant_alert", "tenant_id", "alert_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    security_event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert", back_populates="alert_events")
    security_event: Mapped[SecurityEvent] = relationship("SecurityEvent")


class AlertNote(Base):
    """Analyst investigation note attached to a tenant-scoped security alert."""

    __tablename__ = "alert_notes"
    __table_args__ = (
        Index("ix_alert_notes_tenant_alert_ts", "tenant_id", "alert_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    author_name: Mapped[str] = mapped_column(String(120), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert", back_populates="notes")


class AlertHistory(Base):
    """Append-only lifecycle activity and status transition log for an alert."""

    __tablename__ = "alert_history"
    __table_args__ = (
        Index("ix_alert_history_tenant_alert_ts", "tenant_id", "alert_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    from_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    to_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    detail: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert", back_populates="history")


# ============================================================================
# Phase 6: Threat Intelligence, Deterministic Risk Scoring & AI Analysis
# ============================================================================


class ThreatIndicator(Base):
    """Tenant-scoped Threat Intelligence Indicator (IOC)."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("tenant_id", "indicator_type", "value", name="uq_ti_tenant_type_value"),
        Index("ix_ti_tenant_active", "tenant_id", "is_active"),
        Index("ix_ti_tenant_type", "tenant_id", "indicator_type"),
        Index("ix_ti_tenant_sev", "tenant_id", "severity"),
        Index("ix_ti_tenant_value", "tenant_id", "value"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    indicator_type: Mapped[str] = mapped_column(String(24), nullable=False)  # ip | domain | url | hash
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    threat_category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    source: Mapped[str] = mapped_column(String(120), nullable=False, default="Manual Entry")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class AlertIndicatorMatch(Base):
    """Correlation link between a SecurityAlert and a matching ThreatIndicator."""

    __tablename__ = "alert_indicator_matches"
    __table_args__ = (
        UniqueConstraint("alert_id", "indicator_id", name="uq_alert_ti_match_pair"),
        Index("ix_alert_ti_tenant_alert", "tenant_id", "alert_id"),
        Index("ix_alert_ti_tenant_ind", "tenant_id", "indicator_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    indicator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False
    )
    matched_field: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_value: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    indicator: Mapped[ThreatIndicator] = relationship("ThreatIndicator")
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert")


class EventIndicatorMatch(Base):
    """Correlation link between a SecurityEvent and a matching ThreatIndicator."""

    __tablename__ = "event_indicator_matches"
    __table_args__ = (
        UniqueConstraint("security_event_id", "indicator_id", name="uq_event_ti_match_pair"),
        Index("ix_event_ti_tenant_evt", "tenant_id", "security_event_id"),
        Index("ix_event_ti_tenant_ind", "tenant_id", "indicator_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    security_event_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False
    )
    indicator_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("threat_indicators.id", ondelete="CASCADE"), nullable=False
    )
    matched_field: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_value: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    indicator: Mapped[ThreatIndicator] = relationship("ThreatIndicator")
    security_event: Mapped[SecurityEvent] = relationship("SecurityEvent")


class RiskScore(Base):
    """Deterministic explainable risk score (0-100) for a SecurityAlert."""

    __tablename__ = "risk_scores"
    __table_args__ = (
        UniqueConstraint("tenant_id", "alert_id", name="uq_risk_scores_tenant_alert"),
        Index("ix_risk_scores_tenant_level", "tenant_id", "risk_level"),
        Index("ix_risk_scores_tenant_score", "tenant_id", "score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)  # low | medium | high | critical
    factors: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    ti_match_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Stored strictly separately from the deterministic score
    ai_confidence_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    alert: Mapped[SecurityAlert] = relationship("SecurityAlert")


class RiskScoreHistory(Base):
    """Append-only history of risk score calculations per alert."""

    __tablename__ = "risk_score_history"
    __table_args__ = (
        Index("ix_risk_history_tenant_alert_ts", "tenant_id", "alert_id", "calculated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False)
    factors: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    reason: Mapped[str] = mapped_column(String(160), nullable=False, default="recalculation")
    triggered_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    calculated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class AIAnalysis(Base):
    """Saved structured AI-assisted analysis for a SecurityAlert (advisory only)."""

    __tablename__ = "ai_analyses"
    __table_args__ = (
        Index("ix_ai_analyses_tenant_alert_ts", "tenant_id", "alert_id", "created_at"),
        Index("ix_ai_analyses_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # completed | unavailable | failed
    provider: Mapped[str] = mapped_column(String(64), nullable=False, default="none")
    model: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    threat_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    threat_category: Mapped[str] = mapped_column(String(80), nullable=False, default="")
    risk_assessment: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    confidence_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    potential_attack_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    missing_evidence: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recommended_investigation_steps: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    recommended_remediation_actions: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    uncertainties: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    raw_error: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    review_status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending_review")
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    redaction_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    requested_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    requested_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert")


# ============================================================================
# Phase 7: Security Incident Management, SOAR Playbooks, Approvals & Response
# ============================================================================


class SecurityIncident(Base):
    """Tenant-scoped security incident grouping one or more alerts."""

    __tablename__ = "security_incidents"
    __table_args__ = (
        UniqueConstraint("tenant_id", "incident_code", name="uq_incidents_tenant_code"),
        Index("ix_incidents_tenant_status", "tenant_id", "status"),
        Index("ix_incidents_tenant_sev", "tenant_id", "severity"),
        Index("ix_incidents_tenant_assignee", "tenant_id", "assigned_to_user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    incident_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    priority: Mapped[str] = mapped_column(String(24), nullable=False, default="p3")
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="general")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new")
    assigned_to_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    assigned_to_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    evidence_refs: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    alert_links: Mapped[list["IncidentAlert"]] = relationship(
        "IncidentAlert", back_populates="incident", cascade="all, delete-orphan"
    )
    notes: Mapped[list["IncidentNote"]] = relationship(
        "IncidentNote", back_populates="incident", cascade="all, delete-orphan"
    )
    history: Mapped[list["IncidentHistory"]] = relationship(
        "IncidentHistory", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentAlert(Base):
    """Link table associating SecurityAlerts with a SecurityIncident."""

    __tablename__ = "incident_alerts"
    __table_args__ = (
        UniqueConstraint("incident_id", "alert_id", name="uq_incident_alerts_pair"),
        Index("ix_incident_alerts_tenant_inc", "tenant_id", "incident_id"),
        Index("ix_incident_alerts_tenant_alert", "tenant_id", "alert_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False
    )
    alert_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False
    )
    linked_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    incident: Mapped[SecurityIncident] = relationship("SecurityIncident", back_populates="alert_links")
    alert: Mapped[SecurityAlert] = relationship("SecurityAlert")


class IncidentNote(Base):
    """Analyst investigation note attached to a SecurityIncident."""

    __tablename__ = "incident_notes"
    __table_args__ = (
        Index("ix_incident_notes_tenant_inc_ts", "tenant_id", "incident_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False
    )
    author_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    author_name: Mapped[str] = mapped_column(String(120), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    incident: Mapped[SecurityIncident] = relationship("SecurityIncident", back_populates="notes")


class IncidentHistory(Base):
    """Append-only lifecycle activity timeline for a SecurityIncident."""

    __tablename__ = "incident_history"
    __table_args__ = (
        Index("ix_incident_history_tenant_inc_ts", "tenant_id", "incident_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    incident_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_incidents.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    from_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    to_value: Mapped[str | None] = mapped_column(String(160), nullable=True)
    detail: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    incident: Mapped[SecurityIncident] = relationship("SecurityIncident", back_populates="history")


class SoarPlaybook(Base):
    """Configurable tenant-scoped SOAR playbook definition."""

    __tablename__ = "soar_playbooks"
    __table_args__ = (
        UniqueConstraint("tenant_id", "playbook_code", name="uq_soar_playbooks_tenant_code"),
        Index("ix_soar_playbooks_tenant_enabled", "tenant_id", "is_enabled"),
        Index("ix_soar_playbooks_tenant_trigger", "tenant_id", "trigger_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    playbook_code: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    trigger_severities: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    trigger_categories: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    trigger_conditions: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    steps: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    updated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    versions: Mapped[list["PlaybookVersion"]] = relationship(
        "PlaybookVersion", back_populates="playbook", cascade="all, delete-orphan"
    )


class PlaybookVersion(Base):
    """Immutable version snapshot of a SoarPlaybook."""

    __tablename__ = "playbook_versions"
    __table_args__ = (
        UniqueConstraint("playbook_id", "version", name="uq_playbook_versions_pair"),
        Index("ix_playbook_versions_tenant_pb", "tenant_id", "playbook_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False)
    trigger_severities: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    trigger_categories: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    trigger_conditions: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    steps: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    max_retries: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    changed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    playbook: Mapped[SoarPlaybook] = relationship("SoarPlaybook", back_populates="versions")


class PlaybookExecution(Base):
    """Persisted execution record for a SoarPlaybook run."""

    __tablename__ = "playbook_executions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "execution_code", name="uq_pb_exec_tenant_code"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_pb_exec_tenant_idem"),
        Index("ix_pb_exec_tenant_status", "tenant_id", "status"),
        Index("ix_pb_exec_tenant_pb", "tenant_id", "playbook_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    execution_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    playbook_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("soar_playbooks.id", ondelete="CASCADE"), nullable=False
    )
    playbook_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False, default="manual")
    trigger_entity_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    trigger_entity_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    context: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    current_step_index: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    triggered_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    triggered_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    playbook: Mapped[SoarPlaybook] = relationship("SoarPlaybook")
    step_runs: Mapped[list["PlaybookExecutionStep"]] = relationship(
        "PlaybookExecutionStep", back_populates="execution", cascade="all, delete-orphan"
    )


class PlaybookExecutionStep(Base):
    """Execution state and output for an individual playbook step."""

    __tablename__ = "playbook_execution_steps"
    __table_args__ = (
        UniqueConstraint("execution_id", "step_index", name="uq_pb_exec_step_idx"),
        Index("ix_pb_exec_step_tenant_exec", "tenant_id", "execution_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    execution_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("playbook_executions.id", ondelete="CASCADE"), nullable=False
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    step_name: Mapped[str] = mapped_column(String(160), nullable=False)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    condition: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    error_message: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    approval_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    execution: Mapped[PlaybookExecution] = relationship("PlaybookExecution", back_populates="step_runs")


class ApprovalRequest(Base):
    """Mandatory human approval gate for sensitive SOAR/response actions."""

    __tablename__ = "approval_requests"
    __table_args__ = (
        UniqueConstraint("tenant_id", "approval_code", name="uq_approvals_tenant_code"),
        Index("ix_approvals_tenant_status", "tenant_id", "status"),
        Index("ix_approvals_tenant_expires", "tenant_id", "expires_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    approval_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False, default="entity")
    target_id: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    parameters: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False, default="high")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    requested_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    assigned_approver_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    assigned_approver_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decided_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    decided_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decision_comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    require_separation_of_duties: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    execution_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    history: Mapped[list["ApprovalHistory"]] = relationship(
        "ApprovalHistory", back_populates="approval_request", cascade="all, delete-orphan"
    )


class ApprovalHistory(Base):
    """Append-only audit trail for approval request lifecycle transitions."""

    __tablename__ = "approval_history"
    __table_args__ = (
        Index("ix_approval_history_tenant_req", "tenant_id", "approval_request_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    approval_request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("approval_requests.id", ondelete="CASCADE"), nullable=False
    )
    actor_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    comment: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    approval_request: Mapped[ApprovalRequest] = relationship(
        "ApprovalRequest", back_populates="history"
    )


class ResponseAction(Base):
    """Controlled, auditable response action execution record."""

    __tablename__ = "response_actions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "action_code", name="uq_response_actions_tenant_code"),
        UniqueConstraint("tenant_id", "idempotency_key", name="uq_response_actions_tenant_idem"),
        Index("ix_response_actions_tenant_status", "tenant_id", "status"),
        Index("ix_response_actions_tenant_type", "tenant_id", "action_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    action_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(40), nullable=False, default="entity")
    target_id: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    parameters: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending_approval")
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False, default="builtin")
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    approval_request_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    execution_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    result: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    error_message: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    requested_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    requested_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    logs: Mapped[list["ResponseExecutionLog"]] = relationship(
        "ResponseExecutionLog", back_populates="response_action", cascade="all, delete-orphan"
    )


class ResponseExecutionLog(Base):
    """Structured execution log entry for a ResponseAction."""

    __tablename__ = "response_execution_logs"
    __table_args__ = (
        Index("ix_response_logs_tenant_action", "tenant_id", "response_action_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    response_action_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("response_actions.id", ondelete="CASCADE"), nullable=False
    )
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    message: Mapped[str] = mapped_column(String(255), nullable=False)
    detail: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    response_action: Mapped[ResponseAction] = relationship("ResponseAction", back_populates="logs")


# ============================================================================
# Phase 8: SOC Command Center, Threat Hunting, Entities, ATT&CK & Reporting
# ============================================================================


class SavedHuntingQuery(Base):
    """Tenant-scoped saved structured threat hunting query."""

    __tablename__ = "saved_hunting_queries"
    __table_args__ = (
        Index("ix_saved_hunt_tenant_target", "tenant_id", "target_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="events")
    filters: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    sort_by: Mapped[str] = mapped_column(String(48), nullable=False, default="timestamp")
    sort_dir: Mapped[str] = mapped_column(String(8), nullable=False, default="desc")
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class HuntingQueryHistory(Base):
    """Execution audit log for threat hunting queries."""

    __tablename__ = "hunting_query_history"
    __table_args__ = (
        Index("ix_hunt_hist_tenant_ts", "tenant_id", "executed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    saved_query_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("saved_hunting_queries.id", ondelete="SET NULL"), nullable=True
    )
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    filters: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    executed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    executed_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class SecurityEntity(Base):
    """Derived or indexed security entity (IP, domain, user, host, process, hash)."""

    __tablename__ = "security_entities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "entity_type", "value", name="uq_entities_tenant_type_val"),
        Index("ix_entities_tenant_type", "tenant_id", "entity_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(String(512), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    metadata_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)


class EntityRelationship(Base):
    """Observed relationship edge between two SecurityEntities."""

    __tablename__ = "entity_relationships"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "source_entity_id", "target_entity_id", "relationship_type",
            name="uq_entity_rel_edge",
        ),
        Index("ix_entity_rel_tenant_src", "tenant_id", "source_entity_id"),
        Index("ix_entity_rel_tenant_tgt", "tenant_id", "target_entity_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    source_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_entities.id", ondelete="CASCADE"), nullable=False
    )
    target_entity_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_entities.id", ondelete="CASCADE"), nullable=False
    )
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False)
    source_record_type: Mapped[str] = mapped_column(String(32), nullable=False, default="observed")
    source_record_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    is_hypothesis: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class AttackTechniqueMapping(Base):
    """Tenant-scoped mapping of rules, alerts, or incidents to validated MITRE ATT&CK techniques."""

    __tablename__ = "attack_technique_mappings"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id", "entity_type", "entity_id", "technique_id",
            name="uq_attack_map_entity_tech",
        ),
        Index("ix_attack_map_tenant_tech", "tenant_id", "technique_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)  # rule | alert | incident
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False)
    tactic_id: Mapped[str] = mapped_column(String(24), nullable=False)
    technique_id: Mapped[str] = mapped_column(String(24), nullable=False)
    sub_technique_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

class GeneratedReport(Base):
    """Persisted SOC report metadata and structured payload generated from real DB data."""

    __tablename__ = "generated_reports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "report_code", name="uq_reports_tenant_code"),
        Index("ix_reports_tenant_type", "tenant_id", "report_type"),
        Index("ix_reports_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    report_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    report_type: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    payload: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    generated_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    generated_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

# ============================================================================
# Phase 9: AI Security Copilot, Autonomous Investigation & Knowledge Base
# ============================================================================


class AIConversation(Base):
    """Persistent tenant- and user-scoped AI Security Copilot conversation."""

    __tablename__ = "ai_conversations"
    __table_args__ = (
        Index("ix_ai_conv_tenant_user", "tenant_id", "user_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    user_email: Mapped[str] = mapped_column(String(255), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False, default="New Investigation Chat")
    context_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    context_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class AIConversationMessage(Base):
    """Individual message within an AI Security Copilot conversation."""

    __tablename__ = "ai_conversation_messages"
    __table_args__ = (
        Index("ix_ai_msg_tenant_conv", "tenant_id", "conversation_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    conversation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_conversations.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(24), nullable=False)  # user | assistant | system
    content: Mapped[str] = mapped_column(Text, nullable=False)
    structured_payload: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    citations: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    provider_status: Mapped[str] = mapped_column(String(32), nullable=False, default="ok")
    injection_flagged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIInvestigation(Base):
    """Bounded, evidence-driven autonomous investigation workflow record."""

    __tablename__ = "ai_investigations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "investigation_code", name="uq_ai_inv_tenant_code"),
        Index("ix_ai_inv_tenant_status", "tenant_id", "status"),
        Index("ix_ai_inv_tenant_source", "tenant_id", "source_type", "source_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    investigation_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)  # alert | incident | indicator | entity | saved_query
    source_id: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    idempotency_key: Mapped[str | None] = mapped_column(String(128), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    root_cause_payload: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    attack_techniques: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    confidence_level: Mapped[str] = mapped_column(String(24), nullable=False, default="insufficient")
    provider_used: Mapped[str] = mapped_column(String(64), nullable=False, default="none")
    error_message: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_duration_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    assigned_to_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    assigned_to_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class AIInvestigationStep(Base):
    """Step-level execution trace for an AIInvestigation."""

    __tablename__ = "ai_investigation_steps"
    __table_args__ = (
        Index("ix_ai_inv_step_tenant_inv", "tenant_id", "investigation_id", "step_index"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False
    )
    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    step_name: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    detail: Mapped[str] = mapped_column(String(500), nullable=False, default="")
    output_summary: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AIInvestigationEvidence(Base):
    """Deduplicated, verifiable evidence item collected during an investigation."""

    __tablename__ = "ai_investigation_evidence"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id", "evidence_type", "source_id",
            name="uq_ai_ev_inv_type_src",
        ),
        Index("ix_ai_ev_tenant_inv", "tenant_id", "investigation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False
    )
    evidence_type: Mapped[str] = mapped_column(String(32), nullable=False)  # event | alert | incident | indicator | relationship | risk_score
    source_id: Mapped[str] = mapped_column(String(120), nullable=False)
    source_label: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    relevance_score: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    metadata_json: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    analyst_annotation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIInvestigationFinding(Base):
    """Distinguished finding or hypothesis produced by an investigation."""

    __tablename__ = "ai_investigation_findings"
    __table_args__ = (
        Index("ix_ai_find_tenant_inv", "tenant_id", "investigation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False
    )
    classification: Mapped[str] = mapped_column(String(32), nullable=False)  # confirmed_observation | supported_inference | unverified_hypothesis | insufficient_evidence
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_ai_generated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIRecommendation(Base):
    """Advisory recommendation requiring analyst review; never auto-executes containment."""

    __tablename__ = "ai_recommendations"
    __table_args__ = (
        Index("ix_ai_rec_tenant_inv", "tenant_id", "investigation_id"),
        Index("ix_ai_rec_tenant_status", "tenant_id", "review_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    investigation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_investigations.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    reasoning_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    supporting_evidence_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    risk_level: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    requires_human_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIRecommendationReview(Base):
    """Append-only review audit trail for AIRecommendations."""

    __tablename__ = "ai_recommendation_reviews"
    __table_args__ = (
        Index("ix_ai_rec_rev_tenant_rec", "tenant_id", "recommendation_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    recommendation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("ai_recommendations.id", ondelete="CASCADE"), nullable=False
    )
    reviewer_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewer_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    from_status: Mapped[str] = mapped_column(String(24), nullable=False)
    to_status: Mapped[str] = mapped_column(String(24), nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIToolExecutionLog(Base):
    """Audit log for every controlled AI read-only tool invocation."""

    __tablename__ = "ai_tool_execution_logs"
    __table_args__ = (
        Index("ix_ai_tool_tenant_ts", "tenant_id", "executed_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)  # success | denied | error
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_message: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIKnowledgeEntry(Base):
    """Tenant-scoped analyst-verified investigation knowledge base entry."""

    __tablename__ = "ai_knowledge_entries"
    __table_args__ = (
        Index("ix_ai_kb_tenant_status", "tenant_id", "review_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    lessons_learned: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_investigation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evidence_refs: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    review_status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft")  # draft | approved | archived
    created_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class AIProviderUsage(Base):
    """Per-request AI provider usage, latency, and validation tracking."""

    __tablename__ = "ai_provider_usage"
    __table_args__ = (
        Index("ix_ai_usage_tenant_ts", "tenant_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    operation: Mapped[str] = mapped_column(String(48), nullable=False)  # copilot | investigation | eval
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # success | unavailable | failed | schema_error
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    input_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    output_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    estimated_cost_usd: Mapped[str | None] = mapped_column(String(32), nullable=True)
    redaction_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AIEvaluationRun(Base):
    """Repeatable synthetic scenario evaluation results for AI quality monitoring."""

    __tablename__ = "ai_evaluation_runs"
    __table_args__ = (
        Index("ix_ai_eval_tenant_ts", "tenant_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    dataset_name: Mapped[str] = mapped_column(String(120), nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    passed_cases: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    metrics: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    case_results: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    run_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    run_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


# ============================================================================
# Phase 10: Enterprise Security Posture, Assets, Vulnerabilities & Controls
# ============================================================================


class ManagedAsset(Base):
    """Tenant-scoped managed asset inventory record."""

    __tablename__ = "managed_assets"
    __table_args__ = (
        UniqueConstraint("tenant_id", "asset_ref", name="uq_managed_assets_tenant_ref"),
        Index("ix_assets_tenant_type", "tenant_id", "asset_type"),
        Index("ix_assets_tenant_crit", "tenant_id", "criticality"),
        Index("ix_assets_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_ref: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(40), nullable=False, default="server")
    hostname: Mapped[str | None] = mapped_column(String(160), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    environment: Mapped[str] = mapped_column(String(40), nullable=False, default="production")
    business_owner: Mapped[str | None] = mapped_column(String(160), nullable=True)
    department: Mapped[str | None] = mapped_column(String(120), nullable=True)
    criticality: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    operating_system: Mapped[str | None] = mapped_column(String(120), nullable=True)
    data_sensitivity: Mapped[str] = mapped_column(String(32), nullable=False, default="internal")
    external_exposure: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    discovery_source: Mapped[str] = mapped_column(String(48), nullable=False, default="manual")
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class AssetObservation(Base):
    """Passive observation history for a managed asset."""

    __tablename__ = "asset_observations"
    __table_args__ = (
        Index("ix_asset_obs_tenant_asset", "tenant_id", "asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="CASCADE"), nullable=False
    )
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(String(120), nullable=False)
    observed_hostname: Mapped[str | None] = mapped_column(String(160), nullable=True)
    observed_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AssetDiscoveryCandidate(Base):
    """Passively discovered asset candidate awaiting analyst reconciliation."""

    __tablename__ = "asset_discovery_candidates"
    __table_args__ = (
        UniqueConstraint("tenant_id", "identifier_type", "identifier_value", name="uq_disc_cand_tenant_ident"),
        Index("ix_disc_cand_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    identifier_type: Mapped[str] = mapped_column(String(24), nullable=False)  # hostname | ip
    identifier_value: Mapped[str] = mapped_column(String(255), nullable=False)
    discovery_source: Mapped[str] = mapped_column(String(48), nullable=False, default="events")
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    source_evidence_ref: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")  # pending | approved | rejected
    reconciled_asset_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    reviewed_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AssetRelationship(Base):
    """Observed relationship edge involving a managed asset."""

    __tablename__ = "asset_relationships"
    __table_args__ = (
        Index("ix_asset_rel_tenant_asset", "tenant_id", "asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="CASCADE"), nullable=False
    )
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(120), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False)
    is_hypothesis: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class Vulnerability(Base):
    """Tenant-scoped vulnerability record (no fabricated CVEs or CVSS scores)."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("tenant_id", "vuln_code", name="uq_vuln_tenant_code"),
        Index("ix_vuln_tenant_status", "tenant_id", "status"),
        Index("ix_vuln_tenant_sev", "tenant_id", "severity"),
        Index("ix_vuln_tenant_cve", "tenant_id", "cve_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    vuln_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    cve_id: Mapped[str | None] = mapped_column(String(40), nullable=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    cvss_score: Mapped[str | None] = mapped_column(String(12), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    exploitation_source: Mapped[str | None] = mapped_column(String(80), nullable=True)
    detection_source: Mapped[str] = mapped_column(String(80), nullable=False, default="manual")
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False, default="")
    assigned_to_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_refs: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    analyst_notes: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class AssetVulnerability(Base):
    """Association between a ManagedAsset and a Vulnerability."""

    __tablename__ = "asset_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("asset_id", "vulnerability_id", name="uq_asset_vuln_pair"),
        Index("ix_asset_vuln_tenant", "tenant_id", "asset_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="CASCADE"), nullable=False
    )
    vulnerability_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class VulnerabilityHistory(Base):
    """Append-only lifecycle history for a Vulnerability."""

    __tablename__ = "vulnerability_history"
    __table_args__ = (
        Index("ix_vuln_hist_tenant_vuln", "tenant_id", "vulnerability_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    vulnerability_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    detail: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class RemediationTask(Base):
    """Remediation task linked to vulnerabilities, assets, and optional incidents."""

    __tablename__ = "remediation_tasks"
    __table_args__ = (
        UniqueConstraint("tenant_id", "task_code", name="uq_rem_task_tenant_code"),
        Index("ix_rem_task_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    task_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    vulnerability_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    assigned_to_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    priority: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verification_evidence: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verified_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class RemediationHistory(Base):
    """Append-only history for RemediationTask transitions."""

    __tablename__ = "remediation_history"
    __table_args__ = (
        Index("ix_rem_hist_tenant_task", "tenant_id", "task_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    task_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("remediation_tasks.id", ondelete="CASCADE"), nullable=False
    )
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    from_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    note: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class RiskAcceptanceRequest(Base):
    """Formal risk acceptance request enforcing separation of duties and expiration."""

    __tablename__ = "risk_acceptance_requests"
    __table_args__ = (
        UniqueConstraint("tenant_id", "acceptance_code", name="uq_risk_acc_tenant_code"),
        Index("ix_risk_acc_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    acceptance_code: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    business_justification: Mapped[str] = mapped_column(Text, nullable=False)
    compensating_controls: Mapped[str] = mapped_column(Text, nullable=False, default="")
    asset_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="SET NULL"), nullable=True
    )
    vulnerability_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True
    )
    risk_owner_email: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_by_user_id: Mapped[str] = mapped_column(String(36), nullable=False)
    requested_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_by_user_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    approved_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")  # pending | approved | rejected | revoked | expired
    decision_reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class RiskAcceptanceHistory(Base):
    """Immutable audit trail for RiskAcceptanceRequest lifecycle."""

    __tablename__ = "risk_acceptance_history"
    __table_args__ = (
        Index("ix_risk_acc_hist_tenant_req", "tenant_id", "request_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    request_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("risk_acceptance_requests.id", ondelete="CASCADE"), nullable=False
    )
    actor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    to_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    comment: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SecurityFramework(Base):
    """Versioned security control framework catalog (curated subset)."""

    __tablename__ = "security_frameworks"
    __table_args__ = (
        UniqueConstraint("tenant_id", "code", name="uq_sec_fw_tenant_code"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    code: Mapped[str] = mapped_column(String(48), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class SecurityControl(Base):
    """Individual security control reference within a framework subset."""

    __tablename__ = "security_controls"
    __table_args__ = (
        UniqueConstraint("tenant_id", "control_ref", name="uq_sec_ctrl_tenant_ref"),
        Index("ix_sec_ctrl_tenant_fw", "tenant_id", "framework_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    framework_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_frameworks.id", ondelete="CASCADE"), nullable=False
    )
    control_ref: Mapped[str] = mapped_column(String(48), nullable=False)
    family: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    implementation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="not_assessed")
    owner_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    evidence_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    assessed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_review_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class ControlAssessment(Base):
    """Append-only assessment history for a SecurityControl."""

    __tablename__ = "control_assessments"
    __table_args__ = (
        Index("ix_ctrl_assess_tenant_ctrl", "tenant_id", "control_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    control_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("security_controls.id", ondelete="CASCADE"), nullable=False
    )
    assessor_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_refs: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ExposureScore(Base):
    """Deterministic, explainable exposure score (0-100) per ManagedAsset."""

    __tablename__ = "exposure_scores"
    __table_args__ = (
        UniqueConstraint("tenant_id", "asset_id", name="uq_exposure_tenant_asset"),
        Index("ix_exposure_tenant_score", "tenant_id", "score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="CASCADE"), nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    exposure_level: Mapped[str] = mapped_column(String(24), nullable=False)
    factors: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    missing_data_notes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class ExposureScoreHistory(Base):
    """Append-only history of exposure score calculations."""

    __tablename__ = "exposure_score_history"
    __table_args__ = (
        Index("ix_exposure_hist_tenant_asset", "tenant_id", "asset_id", "calculated_at"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    tenant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    asset_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("managed_assets.id", ondelete="CASCADE"), nullable=False
    )
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    exposure_level: Mapped[str] = mapped_column(String(24), nullable=False)
    factors: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
