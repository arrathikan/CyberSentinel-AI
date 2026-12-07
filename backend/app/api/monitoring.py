"""Local operator API for passive capture and monitoring history."""

import hashlib
import logging
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool

from backend.app.api.records import AlertID, Database, Limit, Offset, Page
from backend.app.database.models import MonitoringSession
from backend.app.services.monitoring import (
    ACTIVE_STATUSES,
    EXTRACTOR_VERSION,
    TOKEN,
    FlowEvent,
    SessionView,
    Stats,
    maintain_history,
)

logger = logging.getLogger(__name__)
bearer = HTTPBearer(auto_error=False)


def require_operator(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    response.headers["Cache-Control"] = "no-store"
    if not request.app.state.monitoring.settings.configured():
        raise HTTPException(503, "Live capture is disabled.")
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Live capture requires a loopback connection.")
    token = os.environ["LIVE_CAPTURE_TOKEN"]
    if (
        credentials is None
        or not TOKEN.fullmatch(credentials.credentials)
        or not secrets.compare_digest(credentials.credentials, token)
    ):
        raise HTTPException(
            401,
            "A live capture operator token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return hashlib.sha256(token.encode()).hexdigest()


Owner = Annotated[str, Depends(require_operator)]
router = APIRouter(prefix="/api/v1/monitoring", tags=["Live monitoring"])


def get_owned(db, session_id, owner):
    row = db.scalar(
        select(MonitoringSession).where(
            MonitoringSession.id == session_id, MonitoringSession.owner_key == owner
        )
    )
    if row is None:
        raise HTTPException(404, "Monitoring session not found.")
    return row


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interface: str = Field(min_length=1, max_length=32)


class Stop(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: int = Field(gt=0, le=2147483647)


@router.get("/interfaces")
def interfaces(request: Request, owner: Owner):
    settings = request.app.state.monitoring.settings
    return {
        "interfaces": settings.authorized_available_interfaces(),
        "permission": "checked_on_start",
        "max_session_seconds": settings.duration,
    }


def reserve(db, settings, owner, interface, predictor):
    now = datetime.now(UTC)
    try:
        with db.begin():
            maintain_history(db, settings, now, prune=True)
            existing = db.scalar(
                select(MonitoringSession).where(MonitoringSession.active_slot == 1)
            )
            if existing:
                if (
                    existing.owner_key == owner
                    and existing.interface == interface
                    and existing.status != "stopping"
                ):
                    return SessionView.model_validate(existing), False
                raise HTTPException(409, "A capture session is already active.")
            recent_count = db.scalar(
                select(func.count())
                .select_from(MonitoringSession)
                .where(MonitoringSession.started_at >= now - timedelta(minutes=1))
            )
            if recent_count >= 6:
                raise HTTPException(
                    429,
                    "Capture start rate limit reached.",
                    headers={"Retry-After": "60"},
                )
            row = MonitoringSession(
                owner_key=owner,
                active_slot=1,
                interface=interface,
                started_at=now,
                updated_at=now,
                status="starting",
                model=predictor.model_name,
                model_version=predictor.model_version,
                model_sha256=predictor.artifact_sha256,
                extractor_version=EXTRACTOR_VERSION,
                stats=Stats().model_dump(mode="json"),
                activity=[],
            )
            db.add(row)
            db.flush()
            return SessionView.model_validate(row), True
    except IntegrityError as exc:
        raise HTTPException(409, "A capture session is already active.") from exc


def duplicate(db, session_id, owner, interface):
    with db.begin():
        existing = db.scalar(
            select(MonitoringSession).where(
                MonitoringSession.id == session_id,
                MonitoringSession.owner_key == owner,
                MonitoringSession.interface == interface,
                MonitoringSession.status.in_({"starting", "running"}),
            )
        )
        return SessionView.model_validate(existing) if existing else None


@router.post("/start", status_code=202)
async def start(
    payload: Start, request: Request, db: Database, owner: Owner
) -> SessionView:
    service = request.app.state.monitoring
    if payload.interface not in service.settings.authorized_available_interfaces():
        raise HTTPException(
            403, "This interface is unavailable or outside the capture allowlist."
        )
    async with service.lock:
        if service.job is not None and not service.job.done():
            existing = await run_in_threadpool(
                duplicate, db, service.session_id, owner, payload.interface
            )
            if existing:
                return existing
            raise HTTPException(409, "A capture session is active or winding down.")
        view, created = await run_in_threadpool(
            reserve,
            db,
            service.settings,
            owner,
            payload.interface,
            request.app.state.predictor,
        )
        if created:
            service.start(view.id, db.get_bind(), payload.interface)
            logger.info("Passive capture start requested for session %d", view.id)
        return view


def mark_stopping(db, session_id, owner):
    with db.begin():
        row = get_owned(db, session_id, owner)
        if row.status in ACTIVE_STATUSES:
            db.execute(
                update(MonitoringSession)
                .where(
                    MonitoringSession.id == session_id,
                    MonitoringSession.status.in_({"starting", "running"}),
                )
                .values(status="stopping")
            )
            db.refresh(row)
        return SessionView.model_validate(row)


@router.post("/stop", status_code=202)
async def stop(
    payload: Stop, request: Request, db: Database, owner: Owner
) -> SessionView:
    view = await run_in_threadpool(mark_stopping, db, payload.session_id, owner)
    if view.status == "stopping":
        request.app.state.monitoring.signal_stop(view.id)
        logger.info("Passive capture stop requested for session %d", view.id)
    return view


@router.get("/status")
def status(request: Request, db: Database, owner: Owner):
    with db.begin():
        maintain_history(db, request.app.state.monitoring.settings, datetime.now(UTC))
        row = db.scalar(
            select(MonitoringSession)
            .where(MonitoringSession.owner_key == owner)
            .order_by(MonitoringSession.id.desc())
            .limit(1)
        )
        session = SessionView.model_validate(row) if row else None
    return {
        "session": session,
        "inference": {
            "status": "incompatible",
            "required_feature_count": len(request.app.state.predictor.features),
            "reason": "Live extraction has not been validated against the historical CIC-IDS2017 model inputs.",
        },
    }


@router.get("/sessions")
def sessions(
    db: Database, owner: Owner, limit: Limit = 20, offset: Offset = 0
) -> Page[SessionView]:
    query = select(MonitoringSession).where(MonitoringSession.owner_key == owner)
    return Page(
        items=[
            SessionView.model_validate(row)
            for row in db.scalars(
                query.order_by(MonitoringSession.id.desc()).limit(limit).offset(offset)
            )
        ],
        total=db.scalar(select(func.count()).select_from(query.subquery())),
        limit=limit,
        offset=offset,
    )


@router.get("/sessions/{session_id}")
def history(session_id: AlertID, db: Database, owner: Owner) -> SessionView:
    return SessionView.model_validate(get_owned(db, session_id, owner))


@router.get("/events")
def events(
    session_id: int, db: Database, owner: Owner, limit: Limit = 20, offset: Offset = 0
) -> Page[FlowEvent]:
    if not 1 <= session_id <= 2147483647:
        raise HTTPException(422, "Invalid monitoring session ID.")
    flows = Stats.model_validate(get_owned(db, session_id, owner).stats).flows
    return Page(
        items=flows[offset : offset + limit],
        total=len(flows),
        limit=limit,
        offset=offset,
    )
