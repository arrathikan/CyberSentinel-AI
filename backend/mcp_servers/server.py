"""CyberSentinel-AI local stdio MCP server."""

import logging
import os
from datetime import timedelta, timezone
from functools import lru_cache
from typing import Annotated, Callable, Literal, TypeVar

from fastapi import HTTPException
from mcp.server import MCPServer
from mcp.types import ToolAnnotations
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from backend.app.api.drift import (
    DriftPolicy,
    LatestDrift,
    latest_payload,
    query_latest_report,
)
from backend.app.api.incidents import IncidentRecord, query_incidents
from backend.app.api.records import Page, PredictionRecord, Severity, Status
from backend.app.ml.drift import model_identity
from backend.app.ml.inference import CyberattackPredictor
from backend.app.services.security_queries import (
    AlertMember,
    AlertSummary,
    IncidentSummary,
    alert_summary,
    incident_summary,
    member_details,
    prediction_detail,
)
from backend.app.threat_intelligence.indicator_validation import public_domain, public_ip
from backend.app.threat_intelligence.schemas import IncidentReputation, ReputationHistory
from backend.app.threat_intelligence.service import incident_reputation, saved_reputation

logger = logging.getLogger("cybersentinel.mcp.audit")
server = MCPServer("CyberSentinel security records")
READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
RecordID = Annotated[int, Field(strict=True, ge=1, le=2147483647)]
Limit = Annotated[int, Field(strict=True, ge=1, le=50)]
Offset = Annotated[int, Field(strict=True, ge=0, le=10_000)]
Result = TypeVar("Result", bound=BaseModel)


class Failure(BaseModel):
    status: Literal[
        "forbidden",
        "not_found",
        "unavailable",
        "invalid_request",
        "unsupported",
        "timeout",
    ]
    message: str


class ModelInfo(BaseModel):
    model: str
    model_version: str | None
    artifact_sha256: str
    feature_count: int
    decision_threshold: float
    status: Literal["loaded"] = "loaded"


@lru_cache(maxsize=1)
def reader_engine() -> Engine | None:
    value = os.getenv("SECURITY_MCP_DATABASE_URL")
    if not value:
        return None
    url = make_url(value)
    if url.drivername not in {"postgresql", "postgresql+psycopg"}:
        raise ValueError("PostgreSQL is required")
    # Use only explicitly configured, trusted connection settings.
    return create_engine(
        url.set(drivername="postgresql+psycopg"),
        poolclass=NullPool,
        connect_args={"connect_timeout": 3},
        hide_parameters=True,
    )


@lru_cache(maxsize=1)
def predictor() -> CyberattackPredictor:
    return CyberattackPredictor()


def finish(name: str, result: Result | Failure) -> Result | Failure:
    logger.info(
        "tool=%s outcome=%s",
        name,
        result.status if isinstance(result, Failure) else "ok",
    )
    return result


def allowed(scope: str) -> bool:
    return scope in {
        value.strip() for value in os.getenv("SECURITY_MCP_SCOPES", "").split(",")
    }


def run_read(
    name: str, scope: str, query: Callable[[Session], Result]
) -> Result | Failure:
    if not allowed(scope):
        return finish(
            name, Failure(status="forbidden", message="Tool scope is disabled.")
        )
    try:
        engine = reader_engine()
        if engine is None:
            return finish(
                name,
                Failure(
                    status="unavailable",
                    message="Read-only database is not configured.",
                ),
            )
        with Session(engine) as db, db.begin():
            db.execute(text("SET TRANSACTION READ ONLY"))
            db.execute(text("SET LOCAL statement_timeout = '2s'"))
            db.execute(text("SET LOCAL TIME ZONE 'UTC'"))
            result = query(db)
        return finish(name, result)
    except HTTPException as exc:
        status = "not_found" if exc.status_code == 404 else "invalid_request"
        return finish(
            name, Failure(status=status, message="Requested records are unavailable.")
        )
    except SQLAlchemyError as exc:
        if getattr(getattr(exc, "orig", None), "sqlstate", None) == "57014":
            return finish(
                name, Failure(status="timeout", message="Database query timed out.")
            )
        return finish(
            name, Failure(status="unavailable", message="Read-only query failed.")
        )
    except Exception:
        return finish(
            name, Failure(status="unavailable", message="Read-only query failed.")
        )


def read_reputation(name, indicator, normalize):
    def query(db):
        try:
            value = normalize(indicator)
        except ValueError:
            raise HTTPException(422, "Invalid public indicator.") from None
        return saved_reputation(db, value)

    return run_read(name, "threat_intelligence", query)


@server.tool(annotations=READ_ONLY)
def lookup_ip_reputation(
    ip: Annotated[str, Field(min_length=1, max_length=64)],
) -> ReputationHistory | Failure:
    """Read up to ten stored observations for a public IP. Makes no provider request."""
    return read_reputation("lookup_ip_reputation", ip, public_ip)


@server.tool(annotations=READ_ONLY)
def lookup_domain_reputation(
    domain: Annotated[str, Field(min_length=1, max_length=254)],
) -> ReputationHistory | Failure:
    """Read up to ten stored observations for a public domain. Makes no provider request."""
    return read_reputation("lookup_domain_reputation", domain, public_domain)


@server.tool(annotations=READ_ONLY)
def get_incident_threat_intelligence(
    incident_id: RecordID,
    limit: Limit = 10,
    offset: Offset = 0,
) -> IncidentReputation | Failure:
    """Read analyst-attached intelligence for one incident and its member alerts."""
    return run_read(
        "get_incident_threat_intelligence",
        "threat_intelligence",
        lambda db: incident_reputation(db, incident_id, limit, offset),
    )


@server.tool(annotations=READ_ONLY)
def get_incident(incident_id: RecordID) -> IncidentSummary | Failure:
    """Read a stored incident with related alert count and source references."""
    return run_read(
        "get_incident", "incidents", lambda db: incident_summary(db, incident_id)
    )


@server.tool(annotations=READ_ONLY)
def list_incident_alerts(
    incident_id: RecordID, limit: Limit = 20, offset: Offset = 0
) -> Page[AlertMember] | Failure:
    """List stored incident alerts with associated detection scores."""
    return run_read(
        "list_incident_alerts",
        "incidents",
        lambda db: member_details(db, incident_id, limit, offset),
    )


@server.tool(annotations=READ_ONLY)
def get_alert(alert_id: RecordID) -> AlertSummary | Failure:
    """Read a stored alert, its prediction, and any incident association."""
    return run_read("get_alert", "incidents", lambda db: alert_summary(db, alert_id))


@server.tool(annotations=READ_ONLY)
def search_incidents(
    start: AwareDatetime,
    end: AwareDatetime,
    status: Status | None = None,
    severity: Severity | None = None,
    limit: Limit = 20,
    offset: Offset = 0,
) -> Page[IncidentRecord] | Failure:
    """Query last-seen timestamps in a half-open window of at most 31 days."""
    name = "search_incidents"
    if not allowed("incidents"):
        return finish(
            name, Failure(status="forbidden", message="Tool scope is disabled.")
        )
    try:
        start, end = start.astimezone(timezone.utc), end.astimezone(timezone.utc)
        if not timedelta(0) < end - start <= timedelta(days=31):
            raise ValueError
    except (ValueError, OverflowError):
        return finish(
            name,
            Failure(
                status="invalid_request",
                message="Choose a UTC window of at most 31 days.",
            ),
        )
    return run_read(
        name,
        "incidents",
        lambda db: query_incidents(
            db, limit, offset, status, severity, start=start, end=end
        ),
    )


@server.tool(annotations=READ_ONLY)
def get_model_info() -> ModelInfo | Failure:
    """Read identity, feature count, and threshold of the loaded local model."""
    name = "get_model_info"
    if not allowed("models"):
        return finish(
            name, Failure(status="forbidden", message="Tool scope is disabled.")
        )
    try:
        model = predictor()
        return finish(
            name,
            ModelInfo(
                model=model.model_name,
                model_version=model.model_version,
                artifact_sha256=model.artifact_sha256,
                feature_count=len(model.features),
                decision_threshold=model.threshold,
            ),
        )
    except Exception:
        return finish(
            name,
            Failure(
                status="unavailable", message="The selected model could not be loaded."
            ),
        )


@server.tool(annotations=READ_ONLY)
def get_prediction(prediction_id: RecordID) -> PredictionRecord | Failure:
    """Read a stored prediction without any underlying traffic fields."""
    return run_read(
        "get_prediction", "models", lambda db: prediction_detail(db, prediction_id)
    )


@server.tool(annotations=READ_ONLY)
def get_drift_summary() -> LatestDrift | Failure:
    """Read the latest persisted drift summary for the selected artifact and source."""

    def query(db: Session) -> LatestDrift:
        report = query_latest_report(
            db, model_identity(predictor()), DriftPolicy.from_environment().source
        )
        return latest_payload(db, report)

    return run_read("get_drift_summary", "models", query)


def unsupported(name: str, capability: str) -> Failure:
    return finish(
        name,
        Failure(
            status="unsupported",
            message=f"{capability} is unavailable in this repository.",
        ),
    )


@server.tool(annotations=READ_ONLY)
def get_incident_timeline(incident_id: RecordID) -> Failure:
    """Report availability of persisted investigation timelines."""
    return unsupported("get_incident_timeline", "Investigation timeline storage")


@server.tool(annotations=READ_ONLY)
def get_incident_evidence(incident_id: RecordID) -> Failure:
    """Report availability of incident evidence metadata."""
    return unsupported("get_incident_evidence", "Incident evidence storage")


@server.tool(annotations=READ_ONLY)
def search_evidence(
    incident_id: RecordID, limit: Limit = 20, offset: Offset = 0
) -> Failure:
    """Report availability of incident evidence search."""
    return unsupported("search_evidence", "Evidence search")


@server.tool(annotations=READ_ONLY)
def get_recent_logs() -> Failure:
    """Report availability of an authorized live log source."""
    return unsupported("get_recent_logs", "Live security log collection")


@server.tool(annotations=READ_ONLY)
def get_related_flows() -> Failure:
    """Report availability of recorded flow lookups."""
    return unsupported("get_related_flows", "Network flow storage")


@server.tool(annotations=READ_ONLY)
def summarize_log_statistics() -> Failure:
    """Report availability of live log statistics."""
    return unsupported("summarize_log_statistics", "Live security log statistics")


@server.tool(annotations=READ_ONLY)
def get_prediction_explanation(prediction_id: RecordID) -> Failure:
    """Report availability of stored prediction explanations."""
    return unsupported("get_prediction_explanation", "Prediction explanation storage")


def main():
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
