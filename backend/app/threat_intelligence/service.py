"""Guard provider egress and query saved analyst evidence."""

import ipaddress
import logging
import os

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool

from backend.app.database.models import ThreatIntelObservation
from backend.app.threat_intelligence.cache import (
    evidence_page,
    observations,
    publish,
    reserve,
    validate_context,
)
from backend.app.threat_intelligence.indicator_validation import public_domain
from backend.app.threat_intelligence.providers.reputation import PROVIDERS
from backend.app.threat_intelligence.schemas import (
    Context,
    Enrichment,
    Evidence,
    IncidentReputation,
    Lookup,
    LookupResponse,
    MultiLookup,
    ReputationHistory,
    SourceOutcome,
)

audit = logging.getLogger("cybersentinel.threat_intelligence.audit")


def provider_key(provider):
    if provider.publishes_indicators and (
        os.getenv("VIRUSTOTAL_ALLOW_PUBLICATION") != "true"
        or os.getenv("VIRUSTOTAL_ACCOUNT_MODE") not in {"research", "licensed"}
    ):
        return ""
    value = os.getenv(provider.key_name, "")
    return (
        value
        if value
        and len(value) <= 256
        and value.isascii()
        and value.isprintable()
        and value == value.strip()
        else ""
    )


def setting(name, default, maximum):
    try:
        value = int(os.getenv(name, str(default)))
        if 1 <= value <= maximum:
            return value
    except ValueError:
        pass
    raise HTTPException(503, "Threat intelligence limits are misconfigured.")


def validate_disclosure(payload, provider):
    if not payload.authorize_external_lookup:
        raise HTTPException(422, "Confirm disclosure to the selected provider.")
    if provider.publishes_indicators and not payload.authorize_publication:
        raise HTTPException(
            422, "Confirm VirusTotal scanning and public dataset inclusion."
        )
    try:
        if payload.indicator_kind == "domain":
            if not provider.supports_domains:
                raise HTTPException(
                    422, "The selected provider does not support domains."
                )
            approved = {
                public_domain(item)
                for item in os.getenv("THREAT_INTEL_PUBLIC_DOMAINS", "").split(",")
                if item.strip()
            }
            if payload.indicator not in approved:
                raise HTTPException(
                    422, "The deployment has not approved disclosure of this domain."
                )
            return
        address = ipaddress.ip_address(payload.indicator)
        denied = tuple(
            ipaddress.ip_network(item.strip())
            for item in os.getenv("THREAT_INTEL_DENY_CIDRS", "").split(",")
            if item.strip()
        )
    except ValueError as exc:
        raise HTTPException(
            503, "Threat intelligence address policy is misconfigured."
        ) from exc
    if address.version not in provider.versions:
        raise HTTPException(
            422, "The selected provider does not support this IP version."
        )
    if any(address in network for network in denied):
        raise HTTPException(
            422, "The deployment policy prevents disclosure of this address."
        )


async def lookup(db, payload: Lookup):
    provider = PROVIDERS[payload.provider]
    validate_disclosure(payload, provider)
    key = provider_key(provider)
    if not key:
        raise HTTPException(503, "The selected provider is not configured.")

    licensed = (
        provider.name == "virustotal"
        and os.getenv("VIRUSTOTAL_ACCOUNT_MODE") == "licensed"
    )
    budget_limit = (
        100_000
        if licensed
        else (500 if provider.name == "virustotal" else provider.budget)
    )
    budget = setting(
        f"THREAT_INTEL_{provider.name.upper()}_MAX_REQUESTS",
        provider.budget,
        budget_limit,
    )
    burst = (
        setting(
            "THREAT_INTEL_VIRUSTOTAL_REQUESTS_PER_MINUTE",
            provider.burst,
            60 if licensed else 4,
        )
        if provider.publishes_indicators
        else provider.burst
    )
    found_ttl = setting("THREAT_INTEL_CACHE_SECONDS", 3600, 86400)
    missing_ttl = setting("THREAT_INTEL_NEGATIVE_CACHE_SECONDS", 900, 3600)
    reserved = await run_in_threadpool(reserve, db, provider, payload, budget, burst)
    if isinstance(reserved, int):
        result = await provider.lookup(payload.indicator, key)
        ttl = found_ttl if result.status == "found" else missing_ttl
        reserved = await run_in_threadpool(publish, db, reserved, result, payload, ttl)
    audit.info(
        "provider=%s kind=%s context=%s outcome=%s cached=%s",
        provider.name,
        payload.indicator_kind,
        payload.context.kind if payload.context else "standalone",
        reserved.status,
        reserved.cached,
    )
    return reserved


async def enrich(db, payload: MultiLookup) -> Enrichment:
    sources = []
    for provider in payload.providers:
        one = Lookup(provider=provider, **payload.model_dump(exclude={"providers"}))
        try:
            result = await lookup(db, one)
        except HTTPException as exc:
            if exc.status_code == 404:
                raise
            sources.append(
                SourceOutcome(
                    provider=provider,
                    result=LookupResponse(status="unavailable"),
                    detail=exc.detail,
                )
            )
        else:
            sources.append(SourceOutcome(provider=provider, result=result))
    available = sum(source.result.evidence is not None for source in sources)
    status = (
        "completed"
        if available == len(sources)
        else "partial"
        if available
        else "unavailable"
    )
    return Enrichment(
        indicator=payload.indicator,
        indicator_type=payload.indicator_kind,
        status=status,
        sources=sources,
    )


def saved_reputation(db, value):
    query = observations().where(ThreatIntelObservation.indicator.has(value=value))
    page = evidence_page(db, query, 10, 0)
    return ReputationHistory(
        status="found" if page.items else "no_record", items=page.items
    )


def incident_reputation(db, incident_id, limit=10, offset=0):
    context = Context(kind="incident", id=incident_id)
    validate_context(db, context)
    page = evidence_page(db, observations(context), limit, offset)
    return IncidentReputation(incident_id=incident_id, **page.model_dump())


def reputation_statement(row: Evidence):
    attribution = PROVIDERS[row.provider].display_name
    if row.status == "no_record":
        summary = "no matching record"
    elif row.provider == "abuseipdb" and row.signals.score is not None:
        summary = f"abuse confidence score {row.signals.score}/100"
    elif row.provider == "greynoise" and row.signals.classification is not None:
        summary = f"classification {row.signals.classification}"
    elif row.signals.analysis_stats:
        counts = row.signals.analysis_stats
        detections = [
            f"{counts[kind]} {kind}"
            for kind in ("malicious", "suspicious")
            if kind in counts
        ]
        summary = (
            ", ".join(detections) + " detections"
            if detections
            else "an analysis report"
        )
    else:
        summary = "a provider report"
    return (
        f"Analyst-attached {attribution} lookup returned {summary} "
        f"on {row.observed_at:%Y-%m-%d at %H:%M UTC}. "
        "This provider observation is contextual evidence."
    )
