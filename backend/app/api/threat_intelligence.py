"""Loopback analyst API for authorized reputation lookups and saved evidence."""

import asyncio
import os
import re
import secrets
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.requests import ClientDisconnect

from backend.app.api.records import AlertID, Database, Limit, Offset, Page
from backend.app.database.models import ThreatIndicator, ThreatIntelObservation
from backend.app.threat_intelligence.cache import (
    evidence,
    evidence_page,
    observations,
    provider_cooldown,
    validate_context,
)
from backend.app.threat_intelligence.providers.reputation import PROVIDERS
from backend.app.threat_intelligence.schemas import (
    Context,
    Enrichment,
    Evidence,
    IncidentReputation,
    Lookup,
    LookupResponse,
    MultiLookup,
)
from backend.app.threat_intelligence.service import (
    enrich,
    incident_reputation,
    lookup,
    provider_key,
)

TOKEN = re.compile(r"[A-Za-z0-9_-]{32,128}")
bearer = HTTPBearer(auto_error=False)


def authorize(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    expected = os.getenv("THREAT_INTEL_OPERATOR_TOKEN", "")
    if (
        os.getenv("APP_ENV") != "development"
        or os.getenv("THREAT_INTEL_ENABLED") != "true"
        or not TOKEN.fullmatch(expected)
    ):
        raise HTTPException(503, "Threat intelligence is disabled.")
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Threat intelligence requires a local connection.")
    if (
        credentials is None
        or not TOKEN.fullmatch(credentials.credentials)
        or not secrets.compare_digest(credentials.credentials, expected)
    ):
        raise HTTPException(
            401,
            "A threat intelligence operator token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


class BoundedLookupRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request: Request):
            if request.method != "POST":
                return await handler(request)
            body = bytearray()
            try:
                async with asyncio.timeout(5):
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > 4096:
                            raise HTTPException(413, "Lookup body exceeds 4 KiB.")
                        body.extend(chunk)
            except TimeoutError as exc:
                raise HTTPException(408, "Lookup upload timed out.") from exc
            except ClientDisconnect as exc:
                raise HTTPException(400, "Lookup upload was interrupted.") from exc

            async def receive():
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            return await handler(Request(request.scope, receive))

        return bounded


router = APIRouter(
    prefix="/api/v1/threat-intelligence",
    tags=["Threat intelligence"],
    dependencies=[Depends(authorize)],
    route_class=BoundedLookupRoute,
)


@router.get("/providers")
def providers(db: Database):
    now = datetime.now(UTC)
    return {
        "providers": [
            {
                "id": provider.name,
                "name": provider.display_name,
                "ip_versions": provider.versions,
                "configured": bool(provider_key(provider)),
                "supports_domains": provider.supports_domains,
                "publishes_indicators": provider.publishes_indicators,
                "retry_after": provider_cooldown(db, provider, now),
            }
            for provider in PROVIDERS.values()
        ],
    }


@router.post("/lookups", include_in_schema=False)
@router.post("/lookup")
async def lookup_indicator(
    payload: Lookup | MultiLookup, db: Database
) -> LookupResponse | Enrichment:
    if isinstance(payload, MultiLookup):
        return await enrich(db, payload)
    return await lookup(db, payload)


@router.get("/observations")
def list_evidence(
    db: Database,
    limit: Limit = 20,
    offset: Offset = 0,
    context_kind: Literal["alert", "incident"] | None = None,
    context_id: int | None = None,
) -> Page[Evidence]:
    if (context_kind is None) != (context_id is None) or (
        context_id is not None and not 1 <= context_id <= 2147483647
    ):
        raise HTTPException(422, "Supply a valid record type and ID together.")
    context = (
        Context(kind=context_kind, id=context_id) if context_kind is not None else None
    )
    validate_context(db, context)
    return evidence_page(db, observations(context), limit, offset)


@router.get("/indicators/{indicator_id}")
def get_indicator(
    indicator_id: AlertID, db: Database, limit: Limit = 20, offset: Offset = 0
) -> Page[Evidence]:
    query = observations().where(ThreatIntelObservation.indicator_id == indicator_id)
    if (
        db.get(ThreatIndicator, indicator_id) is None
        or db.scalar(query.limit(1)) is None
    ):
        raise HTTPException(404, "Threat indicator not found.")
    return evidence_page(db, query, limit, offset)


@router.get("/incidents/{incident_id}")
def get_incident_intelligence(
    incident_id: AlertID,
    db: Database,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    offset: Offset = 0,
) -> IncidentReputation:
    return incident_reputation(db, incident_id, limit, offset)


@router.get("/observations/{observation_id}")
def get_evidence(observation_id: AlertID, db: Database) -> Evidence:
    row = db.scalar(observations().where(ThreatIntelObservation.id == observation_id))
    if row is None:
        raise HTTPException(404, "Threat intelligence observation not found.")
    return evidence(row)
