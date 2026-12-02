"""Read-only projection of security records shared with the existing API."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.api.incidents import (
    AlertIncident,
    IncidentMember,
    IncidentRecord,
    alert_incident,
    incident_alerts,
    incident_detail,
)
from backend.app.api.records import AlertRecord, Page, PredictionRecord, alert_record
from backend.app.database.models import Prediction, SecurityAlert
from fastapi import HTTPException


class IncidentSummary(IncidentRecord):
    related_alert_count: int
    source_references: list[str]


class AlertMember(IncidentMember):
    attack_score: float
    source_references: list[str]


class AlertSummary(AlertRecord):
    prediction: PredictionRecord
    incident: AlertIncident | None
    source_references: list[str]


def incident_summary(db: Session, incident_id: int) -> IncidentSummary:
    record = incident_detail(incident_id, db)
    members = incident_alerts(incident_id, db, limit=0, offset=0)
    return IncidentSummary(
        **record.model_dump(),
        related_alert_count=members.total,
        source_references=[f"urn:cybersentinel:incident:{incident_id}"],
    )


def member_details(
    db: Session, incident_id: int, limit: int, offset: int
) -> Page[AlertMember]:
    members = incident_alerts(incident_id, db, limit=limit, offset=offset)
    ids = [member.alert.prediction_id for member in members.items]
    scores = dict(
        db.execute(
            select(Prediction.id, Prediction.attack_score).where(Prediction.id.in_(ids))
        )
        .tuples()
        .all()
    )
    return Page(
        items=[
            AlertMember(
                **member.model_dump(),
                attack_score=scores[member.alert.prediction_id],
                source_references=[
                    f"urn:cybersentinel:alert:{member.alert.id}",
                    f"urn:cybersentinel:prediction:{member.alert.prediction_id}",
                ],
            )
            for member in members.items
        ],
        total=members.total,
        limit=limit,
        offset=offset,
    )


def alert_summary(db: Session, alert_id: int) -> AlertSummary:
    alert = db.get(SecurityAlert, alert_id)
    if alert is None:
        raise HTTPException(404, "Alert not found")
    try:
        incident = alert_incident(alert_id, db)
    except HTTPException as exc:
        if exc.status_code != 404:
            raise
        incident = None
    return AlertSummary(
        **alert_record(alert).model_dump(),
        prediction=PredictionRecord.model_validate(alert.prediction),
        incident=incident,
        source_references=[
            f"urn:cybersentinel:alert:{alert_id}",
            f"urn:cybersentinel:prediction:{alert.prediction_id}",
        ],
    )


def prediction_detail(db: Session, prediction_id: int) -> PredictionRecord:
    record = db.get(Prediction, prediction_id)
    if record is None:
        raise HTTPException(404, "Prediction not found")
    return PredictionRecord.model_validate(record)
