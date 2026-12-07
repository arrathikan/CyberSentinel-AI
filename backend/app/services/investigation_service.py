"""Bounded execution and durable audit of authorized investigation runs."""

import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import HTTPException
from langsmith import tracing_context
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from backend.app.agents.graph import (
    STEP_LIMIT,
    Finding,
    InvestigationReport,
    compile_investigation_graph,
)
from backend.app.api.correlation import utc
from backend.app.database.models import Incident, Investigation
from backend.app.mcp_client.security_client import call_tool, connect_security_tools
from backend.app.threat_intelligence.service import incident_evidence

DEADLINE_SECONDS = 24
LEASE = timedelta(minutes=2)
logger = logging.getLogger(__name__)


def event(kind: str) -> dict:
    return {"kind": kind, "timestamp": datetime.now(timezone.utc).isoformat()}


def bound_statements(db: Session) -> None:
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SET LOCAL statement_timeout = '3s'"))


def claim(db: Session, incident_id: int, key: UUID) -> tuple[int, bool]:
    with db.begin():
        bound_statements(db)
        if (
            db.scalar(
                select(Incident.id).where(Incident.id == incident_id).with_for_update()
            )
            is None
        ):
            raise HTTPException(404, "Incident not found.")
        now = datetime.now(timezone.utc)
        active = db.scalar(
            select(Investigation)
            .where(
                Investigation.incident_id == incident_id,
                Investigation.status == "running",
            )
            .with_for_update()
        )
        if active is not None and now - utc(active.started_at) >= LEASE:
            active.status = "failed"
            active.completed_at = now
            active.failure = "The previous execution lease expired."
            active.events = [*active.events, event("investigation_failed")]
            db.flush()
            active = None

        previous = db.scalar(
            select(Investigation).where(
                Investigation.incident_id == incident_id,
                Investigation.request_key == str(key),
            )
        )
        if previous is not None:
            return previous.id, False
        if active is not None:
            raise HTTPException(
                409, "An investigation is already running for this incident."
            )
        run = Investigation(
            incident_id=incident_id,
            request_key=str(key),
            status="running",
            started_at=now,
            events=[event("investigation_started")],
        )
        db.add(run)
        db.flush()
        return run.id, True


async def execute(run_id: int, incident_id: int, on_stage):
    environment = {
        "SECURITY_MCP_SCOPES": "incidents",
        "SECURITY_MCP_DATABASE_URL": os.getenv("SECURITY_MCP_DATABASE_URL", ""),
    }
    async with asyncio.timeout(DEADLINE_SECONDS):
        async with connect_security_tools(timeout=4, environment=environment) as client:

            async def read(name, arguments):
                return await call_tool(client, name, arguments)

            graph = compile_investigation_graph(read, on_stage)
            with tracing_context(enabled=False):
                return await graph.ainvoke(
                    {"investigation_id": run_id, "incident_id": incident_id},
                    config={"recursion_limit": STEP_LIMIT},
                )


def run_investigation(db: Session, run_id: int, incident_id: int) -> None:
    def record_stage(kind: str):
        with db.begin():
            bound_statements(db)
            run = db.get(Investigation, run_id, with_for_update=True)
            if run is not None and run.status == "running":
                run.events = [*run.events, event(kind)]

    report = None
    failure = None
    try:
        state = asyncio.run(execute(run_id, incident_id, record_stage))
        if "report" in state:
            report = InvestigationReport.model_validate(state["report"])
        else:
            failure = state.get("failure", "Investigation ended without a report.")
    except TimeoutError:
        failure = "Investigation exceeded its execution deadline."
    except Exception as exc:
        logger.warning(
            "Investigation execution failed id=%s error_type=%s",
            run_id,
            type(exc).__name__,
        )
        failure = "Investigation execution failed."

    with db.begin():
        bound_statements(db)
        run = db.get(Investigation, run_id, with_for_update=True)
        if run is None or run.status != "running":
            return
        if report:
            for statement, reference in incident_evidence(db, incident_id):
                report.findings.append(Finding(statement=statement, source_references=[reference]))
                report.source_references.append(reference)
        run.status = report.status if report else "failed"
        run.report = report.model_dump(mode="json") if report else None
        run.failure = failure
        run.completed_at = datetime.now(timezone.utc)
        run.events = [
            *run.events,
            event("report_generated" if report else "investigation_failed"),
        ]
