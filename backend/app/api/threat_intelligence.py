"""Loopback analyst API for authorized reputation lookups and saved evidence."""

import asyncio
import os
import re
import secrets
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select
from starlette.requests import ClientDisconnect

from backend.app.api.records import AlertID, Database, Limit, Offset, Page
from backend.app.database.models import ThreatIntelObservation
from backend.app.threat_intelligence.cache import (
    evidence,
    observations,
    validate_context,
)
from backend.app.threat_intelligence.providers.reputation import PROVIDERS
from backend.app.threat_intelligence.schemas import (
    Context,
    Evidence,
    Lookup,
    LookupResponse,
)
from backend.app.threat_intelligence.service import lookup, provider_key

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
                        if len(body) + len(chunk) > 2048:
                            raise HTTPException(413, "Lookup body exceeds 2 KiB.")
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
def providers():
    return {
        "providers": [
            {
                "id": provider.name,
                "name": provider.display_name,
                "ip_versions": provider.versions,
                "configured": bool(provider_key(provider)),
            }
            for provider in PROVIDERS.values()
        ],
    }


@router.post("/lookups")
async def lookup_ip(payload: Lookup, db: Database) -> LookupResponse:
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
    query = observations(context)
    return Page(
        items=[
            evidence(row)
            for row in db.scalars(
                query.order_by(ThreatIntelObservation.id.desc())
                .limit(limit)
                .offset(offset)
            )
        ],
        total=db.scalar(select(func.count()).select_from(query.subquery())),
        limit=limit,
        offset=offset,
    )


@router.get("/observations/{observation_id}")
def get_evidence(observation_id: AlertID, db: Database) -> Evidence:
    row = db.scalar(observations().where(ThreatIntelObservation.id == observation_id))
    if row is None:
        raise HTTPException(404, "Threat intelligence observation not found.")
    return evidence(row)
