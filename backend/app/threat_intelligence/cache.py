"""Bounded durable lookup cache, provider budgets, and incident evidence queries."""

from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import delete, func, or_, select, text

from backend.app.api.correlation import utc
from backend.app.database.models import (
    Incident,
    IncidentAlert,
    SecurityAlert,
    ThreatIntelLink,
    ThreatIntelObservation,
)
from backend.app.threat_intelligence.schemas import Evidence, LookupResponse

SUCCESS = ("found", "no_record")
RETENTION = timedelta(days=30)
PENDING_LEASE = timedelta(seconds=20)


def lock(db):
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SET LOCAL statement_timeout = '3s'"))
        db.execute(text("SELECT pg_advisory_xact_lock(424173, 3)"))


def validate_context(db, context):
    if context is None:
        return
    model = SecurityAlert if context.kind == "alert" else Incident
    if db.scalar(select(model.id).where(model.id == context.id)) is None:
        raise HTTPException(404, "The selected security record was not found.")


def attach(db, row, context):
    if context is None:
        return
    field = (
        ThreatIntelLink.alert_id
        if context.kind == "alert"
        else ThreatIntelLink.incident_id
    )
    existing = db.scalar(
        select(ThreatIntelLink.id).where(
            ThreatIntelLink.observation_id == row.id,
            field == context.id,
        )
    )
    if existing is None:
        db.add(
            ThreatIntelLink(observation_id=row.id, **{f"{context.kind}_id": context.id})
        )


def evidence(row):
    return Evidence(
        id=row.id,
        provider=row.provider,
        indicator=row.indicator,
        status=row.status,
        signals=row.signals,
        observed_at=utc(row.observed_at),
        expires_at=utc(row.expires_at),
    )


def reserve(db, provider, payload):
    now = datetime.now(UTC)
    with db.begin():
        lock(db)
        validate_context(db, payload.context)
        db.execute(
            delete(ThreatIntelObservation).where(
                ThreatIntelObservation.started_at < now - RETENTION
            ),
            execution_options={"synchronize_session": False},
        )
        provider_rows = select(ThreatIntelObservation).where(
            ThreatIntelObservation.provider == provider.name
        )
        fresh = db.scalar(
            provider_rows.where(
                ThreatIntelObservation.indicator == payload.indicator,
                ThreatIntelObservation.status.in_(SUCCESS),
                ThreatIntelObservation.expires_at > now,
            )
            .order_by(ThreatIntelObservation.id.desc())
            .limit(1)
        )
        if fresh is not None:
            attach(db, fresh, payload.context)
            return LookupResponse(
                status=fresh.status, evidence=evidence(fresh), cached=True
            )

        cooldown = db.scalar(
            provider_rows.where(
                ThreatIntelObservation.status == "rate_limited",
                ThreatIntelObservation.expires_at > now,
            )
            .order_by(ThreatIntelObservation.expires_at.desc())
            .limit(1)
        )
        if cooldown is not None:
            retry = max(1, int((utc(cooldown.expires_at) - now).total_seconds()))
            return LookupResponse(status="rate_limited", retry_after=retry)

        pending = db.scalar(
            provider_rows.where(
                ThreatIntelObservation.status == "pending",
                ThreatIntelObservation.expires_at > now,
            ).limit(1)
        )
        if pending is not None:
            raise HTTPException(409, "A lookup for this provider is already running.")

        window = now - timedelta(hours=provider.window_hours)
        if (
            db.scalar(
                select(func.count()).select_from(
                    provider_rows.where(
                        ThreatIntelObservation.started_at >= window
                    ).subquery()
                )
            )
            >= provider.budget
        ):
            return LookupResponse(status="rate_limited")
        if (
            db.scalar(
                select(func.count()).select_from(
                    provider_rows.where(
                        ThreatIntelObservation.started_at >= now - timedelta(minutes=1)
                    ).subquery()
                )
            )
            >= 4
        ):
            return LookupResponse(status="rate_limited", retry_after=60)

        row = ThreatIntelObservation(
            provider=provider.name,
            indicator="",
            status="pending",
            started_at=now,
            expires_at=now + PENDING_LEASE,
            signals={},
        )
        db.add(row)
        db.flush()
        return row.id


def publish(db, reservation, result, payload):
    now = datetime.now(UTC)
    with db.begin():
        lock(db)
        row = db.get(ThreatIntelObservation, reservation, with_for_update=True)
        if row is None or row.status != "pending" or utc(row.expires_at) <= now:
            return LookupResponse(status="unavailable")
        row.status = result.status
        row.observed_at = now
        if result.status in SUCCESS:
            row.indicator = payload.indicator
            row.signals = result.signals.model_dump(exclude_none=True)
            row.expires_at = now + timedelta(
                hours=1 if result.status == "found" else 0.25
            )
            validate_context(db, payload.context)
            attach(db, row, payload.context)
            return LookupResponse(status=result.status, evidence=evidence(row))
        row.expires_at = now + timedelta(seconds=result.retry_after or 60)
        # Failed requests count against the budget without retaining the lookup IP.
        return LookupResponse(status=result.status, retry_after=result.retry_after)


def observations(context=None):
    query = select(ThreatIntelObservation).where(
        ThreatIntelObservation.status.in_(SUCCESS),
        ThreatIntelObservation.started_at >= datetime.now(UTC) - RETENTION,
    )
    if context is None:
        return query
    link = select(ThreatIntelLink.observation_id)
    if context.kind == "alert":
        link = link.where(ThreatIntelLink.alert_id == context.id)
    else:
        alert_ids = select(IncidentAlert.alert_id).where(
            IncidentAlert.incident_id == context.id
        )
        link = link.where(
            or_(
                ThreatIntelLink.incident_id == context.id,
                ThreatIntelLink.alert_id.in_(alert_ids),
            )
        )
    return query.where(ThreatIntelObservation.id.in_(link))
