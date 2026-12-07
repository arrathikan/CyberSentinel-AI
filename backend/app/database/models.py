"""
CyberAgent AI - SQLAlchemy ORM Models.

Defines:
- Prediction: Stores inference outcomes, predicted labels, and attack scores.
- SecurityAlert: Stores alerts triggered by high-risk prediction events.
"""

from datetime import datetime, timezone
from typing import Any, List

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.app.database.session import Base


class Prediction(Base):
    """
    Records machine learning inference results on network flows.
    """
    __tablename__ = "predictions"
    __table_args__ = (
        CheckConstraint(
            "input_source IN ('manual', 'csv', 'api')", name="ck_prediction_input_source"
        ),
    )
    input_source: Mapped[str | None] = mapped_column(String(12))

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        index=True,
    )
    model_name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )
    model_version: Mapped[str | None] = mapped_column(Text)
    prediction: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    attack_score: Mapped[float] = mapped_column(
        Float,
        nullable=False,
    )
    threshold: Mapped[float] = mapped_column(
        Float,
        default=0.5,
        server_default="0.5",
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    # 1-to-many relationship with cascading delete
    alerts: Mapped[List["SecurityAlert"]] = relationship(
        "SecurityAlert",
        back_populates="prediction",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    @property
    def label(self) -> str:
        return "Attack" if self.prediction else "Benign"

    def to_dict(self) -> dict[str, Any]:
        """Convert model instance to standard dictionary."""
        return {
            "id": self.id,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "label": self.label,
            "prediction": self.prediction,
            "attack_score": self.attack_score,
            "threshold": self.threshold,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<Prediction(id={self.id}, model='{self.model_name}', "
            f"pred={self.prediction}, score={self.attack_score:.4f})>"
        )


class SecurityAlert(Base):
    """
    Represents a detected security threat or alert linked to a prediction.
    """
    __tablename__ = "security_alerts"

    id: Mapped[int] = mapped_column(
        Integer,
        primary_key=True,
        autoincrement=True,
        index=True,
    )
    prediction_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("predictions.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(50),
        default="open",
        server_default="open",
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    # Many-to-1 relationship with Prediction
    prediction: Mapped["Prediction"] = relationship(
        "Prediction",
        back_populates="alerts",
    )

    __table_args__ = (
        UniqueConstraint("prediction_id", name="uq_security_alerts_prediction_id"),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="check_valid_severity",
        ),
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved', 'closed', 'OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED')",
            name="check_valid_status",
        ),
        Index("ix_alerts_severity_status", "severity", "status"),
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert model instance to standard dictionary."""
        return {
            "id": self.id,
            "prediction_id": self.prediction_id,
            "severity": self.severity,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self) -> str:
        return (
            f"<SecurityAlert(id={self.id}, prediction_id={self.prediction_id}, "
            f"severity='{self.severity}', status='{self.status}')>"
        )


class AlertStatusChange(Base):
    """Audit record for a committed alert status transition."""

    __tablename__ = "alert_status_changes"

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        ForeignKey("security_alerts.id", ondelete="CASCADE"), index=True,
    )
    previous_status: Mapped[str] = mapped_column(String(50))
    new_status: Mapped[str] = mapped_column(String(50))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
    )


class Incident(Base):
    """Group of detection alerts with the same pseudonymous flow key."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_correlation_lookup", "correlation_key", "last_seen_at"),
        CheckConstraint("first_seen_at <= last_seen_at", name="ck_incident_seen_order"),
        CheckConstraint(
            "status IN ('open', 'investigating', 'resolved', 'closed')",
            name="ck_incident_status",
        ),
        CheckConstraint(
            "severity IN ('low', 'medium', 'high', 'critical')",
            name="ck_incident_severity",
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    correlation_key: Mapped[str] = mapped_column(String(64))
    title: Mapped[str] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(50), server_default="open", index=True)
    severity: Mapped[str] = mapped_column(String(50), index=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class IncidentAlert(Base):
    """One incident association per original alert."""

    __tablename__ = "incident_alerts"
    __table_args__ = (
        UniqueConstraint("alert_id", name="uq_incident_alerts_alert_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True,
    )
    alert_id: Mapped[int] = mapped_column(ForeignKey("security_alerts.id", ondelete="CASCADE"))
    correlation_reason: Mapped[str] = mapped_column(String(250))
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DriftSample(Base):
    __tablename__ = "drift_samples"

    slot: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    prediction_id: Mapped[int] = mapped_column(Integer)
    model_key: Mapped[str] = mapped_column(String(64))
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    values: Mapped[list] = mapped_column(JSON)
    source: Mapped[str] = mapped_column(String(24))


class DriftReference(Base):
    __tablename__ = "drift_references"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_key: Mapped[str] = mapped_column(String(64), index=True)
    metadata_json: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class DriftReport(Base):
    __tablename__ = "drift_reports"

    id: Mapped[int] = mapped_column(primary_key=True)
    reference_id: Mapped[str] = mapped_column(ForeignKey("drift_references.id"), index=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    sample_count: Mapped[int] = mapped_column(Integer)
    source: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(24))
    drifted_feature_count: Mapped[int] = mapped_column(Integer)
    policy: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class DriftFeatureResult(Base):
    __tablename__ = "drift_feature_results"

    report_id: Mapped[int] = mapped_column(
        ForeignKey("drift_reports.id", ondelete="CASCADE"), primary_key=True,
    )
    position: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(String(24))
    metrics: Mapped[dict] = mapped_column(JSON)


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (
        UniqueConstraint("incident_id", "request_key", name="uq_investigation_request"),
        CheckConstraint(
            "status IN ('running', 'completed', 'completed_with_gaps', 'failed')",
            name="ck_investigation_status",
        ),
        Index(
            "uq_investigation_running", "incident_id", unique=True,
            postgresql_where=text("status = 'running'"),
            sqlite_where=text("status = 'running'"),
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    request_key: Mapped[str] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(24))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    events: Mapped[list] = mapped_column(JSON)
    report: Mapped[dict | None] = mapped_column(JSON(none_as_null=True))
    failure: Mapped[str | None] = mapped_column(Text)


class PredictionBatch(Base):
    __tablename__ = "prediction_batches"

    id: Mapped[int] = mapped_column(primary_key=True)
    request_key: Mapped[str] = mapped_column(String(36), unique=True)
    digest: Mapped[str] = mapped_column(String(64))
    original_filename: Mapped[str] = mapped_column(String(120))
    model_name: Mapped[str] = mapped_column(String(100))
    model_version: Mapped[str | None] = mapped_column(Text)
    threshold: Mapped[float] = mapped_column(Float)
    total_rows: Mapped[int] = mapped_column(Integer)
    processed_rows: Mapped[int] = mapped_column(Integer)
    attack_count: Mapped[int] = mapped_column(Integer)
    failed_rows: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(24))
    duration_ms: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BatchPredictionRow(Base):
    __tablename__ = "batch_prediction_rows"

    batch_id: Mapped[int] = mapped_column(
        ForeignKey("prediction_batches.id", ondelete="CASCADE"), primary_key=True,
    )
    row_number: Mapped[int] = mapped_column(primary_key=True)
    prediction_id: Mapped[int] = mapped_column(ForeignKey("predictions.id"), unique=True)


class PcapAnalysis(Base):
    __tablename__ = "pcap_analyses"
    __table_args__ = (
        CheckConstraint("status = 'incompatible'", name="ck_pcap_analyses_diagnostics_only"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    request_key: Mapped[str] = mapped_column(String(36), unique=True)
    digest: Mapped[str] = mapped_column(String(64))
    original_filename: Mapped[str] = mapped_column(String(120))
    capture_format: Mapped[str] = mapped_column(String(8))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(24))
    extractor_version: Mapped[str] = mapped_column(String(24))
    compatibility: Mapped[dict[str, Any]] = mapped_column(JSON)
    packet_counts: Mapped[dict[str, int]] = mapped_column(JSON)
    extracted_flows: Mapped[int] = mapped_column(Integer)
    incomplete_flows: Mapped[int] = mapped_column(Integer)


class PcapFlow(Base):
    __tablename__ = "pcap_flows"
    __table_args__ = (
        CheckConstraint("protocol IN ('tcp', 'udp')", name="ck_pcap_flow_protocol"),
    )

    analysis_id: Mapped[int] = mapped_column(
        ForeignKey("pcap_analyses.id", ondelete="CASCADE"), primary_key=True
    )
    flow_number: Mapped[int] = mapped_column(primary_key=True)
    protocol: Mapped[str] = mapped_column(String(3))
    diagnostics: Mapped[dict[str, Any]] = mapped_column(JSON)


class MonitoringSession(Base):
    __tablename__ = "monitoring_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_key: Mapped[str] = mapped_column(String(64), index=True)
    active_slot: Mapped[int | None] = mapped_column(unique=True)
    interface: Mapped[str] = mapped_column(String(32))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(48))
    link_type: Mapped[str | None] = mapped_column(String(16))
    model: Mapped[str] = mapped_column(String(100))
    model_version: Mapped[str | None] = mapped_column(Text)
    model_sha256: Mapped[str] = mapped_column(String(64))
    extractor_version: Mapped[str] = mapped_column(String(24))
    stats: Mapped[dict] = mapped_column(JSON)
    activity: Mapped[list] = mapped_column(JSON)


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"

    id: Mapped[int] = mapped_column(primary_key=True)
    value: Mapped[str] = mapped_column(String(253), unique=True)
    kind: Mapped[str] = mapped_column(String(8))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ThreatIntelObservation(Base):
    __tablename__ = "threat_intel_observations"
    __table_args__ = (
        Index("ix_threat_intel_lookup", "indicator_id", "provider", "started_at"),
        Index("ix_threat_intel_budget", "provider", "started_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(24))
    indicator_id: Mapped[int | None] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE")
    )
    indicator: Mapped[ThreatIndicator | None] = relationship()
    status: Mapped[str] = mapped_column(String(24))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    signals: Mapped[dict] = mapped_column(JSON)


class ThreatIntelLink(Base):
    __tablename__ = "threat_intel_links"
    __table_args__ = (
        CheckConstraint(
            "(alert_id IS NULL) <> (incident_id IS NULL)",
            name="ck_threat_intel_one_context",
        ),
        UniqueConstraint("observation_id", "alert_id", name="uq_threat_intel_alert"),
        UniqueConstraint(
            "observation_id", "incident_id", name="uq_threat_intel_incident"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    observation_id: Mapped[int] = mapped_column(
        ForeignKey("threat_intel_observations.id", ondelete="CASCADE"),
        index=True,
    )
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("security_alerts.id", ondelete="CASCADE"),
        index=True,
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
    )
