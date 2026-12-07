"""Guard third-party egress and summarize already stored incident evidence."""

import ipaddress
import os

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool

from backend.app.api.correlation import utc
from backend.app.database.models import ThreatIntelObservation
from backend.app.threat_intelligence.cache import observations, publish, reserve
from backend.app.threat_intelligence.providers.reputation import PROVIDERS
from backend.app.threat_intelligence.schemas import Context, Lookup


def provider_key(provider):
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


async def lookup(db, payload: Lookup):
    if not payload.authorize_external_lookup:
        raise HTTPException(422, "Confirm disclosure to the selected provider.")
    address = ipaddress.ip_address(payload.indicator)
    try:
        denied = tuple(
            ipaddress.ip_network(item.strip())
            for item in os.getenv("THREAT_INTEL_DENY_CIDRS", "").split(",")
            if item.strip()
        )
    except ValueError as exc:
        raise HTTPException(
            503, "Threat intelligence address policy is misconfigured."
        ) from exc
    if any(address in network for network in denied):
        raise HTTPException(
            422, "The deployment policy prevents disclosure of this address."
        )

    provider = PROVIDERS[payload.provider]
    if address.version not in provider.versions:
        raise HTTPException(
            422, "The selected provider does not support this IP version."
        )
    key = provider_key(provider)
    if not key:
        raise HTTPException(503, "The selected provider is not configured.")

    reserved = await run_in_threadpool(reserve, db, provider, payload)
    if not isinstance(reserved, int):
        return reserved
    result = await provider.lookup(payload.indicator, key)
    return await run_in_threadpool(publish, db, reserved, result, payload)


def incident_evidence(db, incident_id):
    """Attach bounded public reputation summaries without exposing indicator text."""
    rows = db.scalars(
        observations(Context(kind="incident", id=incident_id))
        .order_by(ThreatIntelObservation.id.desc())
        .limit(10)
    )
    for row in rows:
        attribution = PROVIDERS[row.provider].display_name
        summary = (
            "no matching record"
            if row.status == "no_record"
            else f"classification {row.signals['classification']}"
            if "classification" in row.signals
            else f"abuse confidence score {row.signals['score']}/100"
        )
        yield (
            (
                f"Analyst-attached {attribution} lookup returned {summary} "
                f"on {utc(row.observed_at):%Y-%m-%d at %H:%M UTC}. "
                "This provider observation is contextual evidence."
            ),
            f"urn:cybersentinel:threat-intel:{row.id}",
        )
