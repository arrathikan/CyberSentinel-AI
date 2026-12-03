"""Investigation routes guarded by an explicit operator bearer credential."""

import os
import re
import secrets
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.agents.graph import InvestigationReport
from backend.app.api.incidents import IncidentID
from backend.app.api.records import Database, Limit, Offset, Page, UtcDatetime
from backend.app.database.models import Incident, Investigation
from backend.app.services.investigation_service import claim, run_investigation

bearer = HTTPBearer(auto_error=False)
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_\-]{32,128}")


def require_operator(
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    response.headers["Cache-Control"] = "no-store"
    expected = os.getenv("INVESTIGATION_ADMIN_TOKEN", "")
    if not TOKEN_PATTERN.fullmatch(expected):
        raise HTTPException(503, "Investigation access is disabled.")
    if (
        credentials is None
        or not TOKEN_PATTERN.fullmatch(credentials.credentials)
        or not secrets.compare_digest(credentials.credentials, expected)
    ):
        raise HTTPException(
            401,
            "Investigation operator credential is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


router = APIRouter(
    prefix="/api/v1",
    tags=["Investigations"],
    dependencies=[Depends(require_operator)],
)
InvestigationID = Annotated[int, Path(ge=1, le=2147483647)]


class ExecutionEvent(BaseModel):
    kind: Literal[
        "investigation_started",
        "triage_completed",
        "evidence_collected",
        "correlation_completed",
        "analysis_completed",
        "report_generated",
        "investigation_failed",
    ]
    timestamp: UtcDatetime


class InvestigationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    incident_id: int
    status: Literal["running", "completed", "completed_with_gaps", "failed"]
    started_at: UtcDatetime
    completed_at: UtcDatetime | None
    failure: str | None


class InvestigationDetail(InvestigationSummary):
    events: list[ExecutionEvent]
    report: InvestigationReport | None


def get_run(db: Session, run_id: int) -> Investigation:
    run = db.get(Investigation, run_id)
    if run is None:
        raise HTTPException(404, "Investigation not found.")
    return run


@router.post("/incidents/{incident_id}/investigate", status_code=201)
def investigate(
    incident_id: IncidentID,
    db: Database,
    response: Response,
    idempotency_key: Annotated[UUID, Header()],
) -> InvestigationDetail:
    run_id, created = claim(db, incident_id, idempotency_key)
    if created:
        run_investigation(db, run_id, incident_id)
    else:
        response.status_code = 200
    return InvestigationDetail.model_validate(get_run(db, run_id))


@router.get("/investigations/{investigation_id}")
def get_investigation(
    investigation_id: InvestigationID, db: Database
) -> InvestigationDetail:
    return InvestigationDetail.model_validate(get_run(db, investigation_id))


@router.get("/investigations/{investigation_id}/report")
def get_report(investigation_id: InvestigationID, db: Database) -> InvestigationReport:
    report = get_run(db, investigation_id).report
    if report is None:
        raise HTTPException(409, "Investigation report is not available.")
    return InvestigationReport.model_validate(report)


@router.get("/incidents/{incident_id}/investigations")
def list_investigations(
    incident_id: IncidentID,
    db: Database,
    limit: Limit = 20,
    offset: Offset = 0,
) -> Page[InvestigationSummary]:
    if db.get(Incident, incident_id) is None:
        raise HTTPException(404, "Incident not found.")
    predicate = Investigation.incident_id == incident_id
    rows = db.scalars(
        select(Investigation)
        .where(predicate)
        .order_by(Investigation.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return Page(
        items=[InvestigationSummary.model_validate(row) for row in rows],
        total=db.scalar(
            select(func.count()).select_from(Investigation).where(predicate)
        ),
        limit=limit,
        offset=offset,
    )
