"""Bounded durable lookup cache, provider budgets, and incident evidence queries."""

from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.orm import joinedload

from backend.app.api.correlation import utc
from backend.app.api.records import Page
from backend.app.database.models import (
    Incident,
    IncidentAlert,
    SecurityAlert,
    ThreatIndicator,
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
    indicator = row.indicator
    if row.provider == "virustotal":
        path = "domain" if indicator.kind == "domain" else "ip-address"
        reference = f"https://www.virustotal.com/gui/{path}/{indicator.value}"
    elif row.provider == "abuseipdb":
        reference = f"https://www.abuseipdb.com/check/{indicator.value}"
    else:
        reference = f"https://viz.greynoise.io/ip/{indicator.value}"
    return Evidence(
        id=row.id,
        indicator_id=indicator.id,
        provider=row.provider,
        indicator=indicator.value,
        indicator_type=indicator.kind,
        provider_reference=reference,
        source_reference=f"urn:cybersentinel:threat-intel:{row.id}",
        status=row.status,
        signals=row.signals,
        observed_at=utc(row.observed_at),
        expires_at=utc(row.expires_at),
    )


def provider_rows(provider):
    return select(ThreatIntelObservation).where(
        ThreatIntelObservation.provider == provider.name
    )


def provider_cooldown(db, provider, now):
    row = db.scalar(
        provider_rows(provider)
        .where(
            ThreatIntelObservation.status == "rate_limited",
            ThreatIntelObservation.expires_at > now,
        )
        .order_by(ThreatIntelObservation.expires_at.desc())
        .limit(1)
    )
    return max(1, int((utc(row.expires_at) - now).total_seconds())) if row else None


def reserve(db, provider, payload, budget, burst):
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
        db.execute(
            delete(ThreatIndicator).where(
                ~select(ThreatIntelObservation.id)
                .where(ThreatIntelObservation.indicator_id == ThreatIndicator.id)
                .exists()
            ),
            execution_options={"synchronize_session": False},
        )
        rows = provider_rows(provider)
        indicator_id = db.scalar(
            select(ThreatIndicator.id).where(ThreatIndicator.value == payload.indicator)
        )
        fresh = db.scalar(
            rows.where(
                ThreatIntelObservation.indicator_id == indicator_id,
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

        retry = provider_cooldown(db, provider, now)
        if retry is not None:
            return LookupResponse(status="rate_limited", retry_after=retry)

        pending = db.scalar(
            rows.where(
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
                    rows.where(ThreatIntelObservation.started_at >= window).subquery()
                )
            )
            >= budget
        ):
            return LookupResponse(status="rate_limited")
        if (
            db.scalar(
                select(func.count()).select_from(
                    rows.where(
                        ThreatIntelObservation.started_at >= now - timedelta(minutes=1)
                    ).subquery()
                )
            )
            >= burst
        ):
            return LookupResponse(status="rate_limited", retry_after=60)

        row = ThreatIntelObservation(
            provider=provider.name,
            status="pending",
            started_at=now,
            expires_at=now + PENDING_LEASE,
            signals={},
        )
        db.add(row)
        db.flush()
        return row.id


def publish(db, reservation, result, payload, cache_seconds):
    now = datetime.now(UTC)
    with db.begin():
        lock(db)
        row = db.get(ThreatIntelObservation, reservation, with_for_update=True)
        if row is None or row.status != "pending" or utc(row.expires_at) <= now:
            return LookupResponse(status="unavailable")
        row.status = result.status
        row.observed_at = now
        if result.status in SUCCESS:
            indicator = db.scalar(
                select(ThreatIndicator).where(
                    ThreatIndicator.value == payload.indicator
                )
            )
            if indicator is None:
                indicator = ThreatIndicator(
                    value=payload.indicator, kind=payload.indicator_kind, created_at=now
                )
                db.add(indicator)
                db.flush()
            row.indicator = indicator
            row.signals = result.signals.model_dump(mode="json", exclude_none=True)
            row.expires_at = now + timedelta(seconds=cache_seconds)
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


def evidence_page(db, query, limit, offset):
    rows = db.scalars(
        query.options(joinedload(ThreatIntelObservation.indicator))
        .order_by(ThreatIntelObservation.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return Page[Evidence](
        items=[evidence(row) for row in rows],
        total=db.scalar(select(func.count()).select_from(query.subquery())),
        limit=limit,
        offset=offset,
    )
