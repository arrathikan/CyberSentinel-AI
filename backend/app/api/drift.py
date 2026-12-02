"""Sample capture and read-only monitoring APIs with opt-in local analysis."""

import hashlib
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    model_validator,
)
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.app.api.incidents import UtcDatetime
from backend.app.api.records import Database, Limit, Offset, Page
from backend.app.database.models import (
    DriftFeatureResult,
    DriftReference,
    DriftReport,
    DriftSample,
)
from backend.app.ml.drift import (
    REFERENCE_PATH,
    FeatureResult,
    ModelIdentity,
    TrainingReference,
    assess,
    model_identity,
    reference_digest,
)
from backend.app.ml.inference import ROOT

router = APIRouter(prefix="/api/v1/model/drift", tags=["Model drift"])
SAMPLE_CAPACITY = 4096
RETENTION = timedelta(hours=24)
REPORT_RETENTION = timedelta(days=90)
Status = Literal["stable", "drifted", "insufficient_data"]
ReportID = Annotated[int, Query(ge=1, le=2147483647)]
logger = logging.getLogger(__name__)


class DriftPolicy(BaseModel):
    collect: bool = False
    source: Literal["incoming", "synthetic"] = "incoming"
    local_analysis: bool = False
    minimum_samples: int = Field(default=100, ge=20, le=SAMPLE_CAPACITY)
    psi_threshold: float = Field(default=0.25, gt=0, allow_inf_nan=False)
    alpha: float = Field(default=0.05, gt=0, lt=1)
    minimum_ks_effect: float = Field(default=0.10, gt=0, le=1)

    @classmethod
    def from_environment(cls):
        policy = cls.model_validate(
            {
                field: os.environ[name]
                for field in cls.model_fields
                if (name := f"DRIFT_{field.upper()}") in os.environ
            }
        )
        policy.local_analysis &= os.getenv("APP_ENV") == "development"
        return policy

    def thresholds(self):
        return self.model_dump(exclude={"collect", "local_analysis", "source"})


class Window(BaseModel):
    model_config = ConfigDict(extra="forbid")

    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def validate_window(self):
        # Compare elapsed time in UTC even when supplied offsets differ.
        try:
            self.start = self.start.astimezone(timezone.utc)
            self.end = self.end.astimezone(timezone.utc)
            if not timedelta(0) < self.end - self.start <= RETENTION:
                raise ValueError("Choose a positive window of at most 24 hours")
        except OverflowError as exc:
            raise ValueError("Window must be representable in UTC") from exc
        return self


class ReportSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    reference_id: str
    window_start: UtcDatetime
    window_end: UtcDatetime
    sample_count: int
    source: Literal["incoming", "synthetic"]
    status: Status
    drifted_feature_count: int
    policy: dict
    created_at: UtcDatetime


class FeatureComparison(FeatureResult):
    report_id: int
    window_start: UtcDatetime
    window_end: UtcDatetime


class DriftWarning(BaseModel):
    report_id: int
    window_start: UtcDatetime
    window_end: UtcDatetime
    features: list[FeatureResult]
    reason: str = "One or more features crossed the configured drift policy."
    action: str = (
        "Review traffic mix and collector changes, then validate model performance with labels."
    )


class LatestDrift(BaseModel):
    report: ReportSummary
    warning: DriftWarning | None


def model_key(identity: ModelIdentity) -> str:
    return hashlib.sha256(identity.model_dump_json().encode()).hexdigest()


def upsert_for(db: Session):
    return pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert


def capture_sample(
    db: Session,
    prediction_id: int,
    identity: ModelIdentity,
    values: dict,
    source: str,
):
    capture_samples(db, identity, [(prediction_id, values)], source)


def capture_samples(db: Session, identity: ModelIdentity, samples: list, source: str):
    """Best-effort capture in a single bounded upsert after predictions commit."""
    now = datetime.now(timezone.utc)
    key = model_key(identity)
    slots = {}
    for prediction_id, values in sorted(samples, key=lambda sample: sample[0]):
        slot = prediction_id % SAMPLE_CAPACITY
        slots[slot] = dict(
            slot=slot, prediction_id=prediction_id, source=source, model_key=key,
            captured_at=now, values=[values[name] for name in identity.features],
        )
    if not slots:
        return
    try:
        with db.begin():
            stmt = upsert_for(db)(DriftSample).values([slots[slot] for slot in sorted(slots)])
            db.execute(stmt.on_conflict_do_update(
                index_elements=[DriftSample.slot],
                set_={
                    name: stmt.excluded[name]
                    for name in ("prediction_id", "model_key", "captured_at", "values", "source")
                },
                where=DriftSample.prediction_id < stmt.excluded.prediction_id,
            ))
    except SQLAlchemyError as exc:
        logger.warning("Drift sample capture failed (%s)", type(exc).__name__)


def load_reference(path: Path, identity: ModelIdentity) -> TrainingReference:
    try:
        reference = TrainingReference.model_validate_json(path.read_bytes())
    except (OSError, ValidationError) as exc:
        raise HTTPException(503, "Training reference is missing or invalid") from exc
    if reference.model != identity or set(reference.features) != set(identity.features):
        raise HTTPException(409, "Training reference does not match the deployed model")
    for feature in reference.features.values():
        if (
            len(feature.counts) != len(feature.edges) + 4
            or sum(feature.counts) != reference.sample_count
            or min(feature.counts) < 0
            or not feature.minimum <= feature.maximum
            or feature.edges != sorted(set(feature.edges))
            or any(
                not feature.minimum < edge < feature.maximum for edge in feature.edges
            )
        ):
            raise HTTPException(
                503, "Training reference contains an invalid distribution"
            )
    return reference


def latest_payload(db: Session, report: DriftReport) -> LatestDrift:
    warning = None
    if report.drifted_feature_count:
        metrics = db.scalars(
            select(DriftFeatureResult.metrics)
            .where(
                DriftFeatureResult.report_id == report.id,
                DriftFeatureResult.status == "drifted",
            )
            .order_by(DriftFeatureResult.position)
        )
        warning = DriftWarning(
            report_id=report.id,
            window_start=report.window_start,
            window_end=report.window_end,
            features=[FeatureResult.model_validate(row) for row in metrics],
        )
    return LatestDrift(report=ReportSummary.model_validate(report), warning=warning)


def latest_report(request: Request, db: Session) -> DriftReport:
    return query_latest_report(
        db, model_identity(request.app.state.predictor), request.app.state.drift_policy.source
    )


def query_latest_report(db: Session, identity: ModelIdentity, source: str) -> DriftReport:
    key = model_key(identity)
    report = db.scalar(
        select(DriftReport)
        .join(DriftReference)
        .where(
            DriftReference.model_key == key,
            DriftReport.source == source,
        )
        .order_by(DriftReport.window_end.desc(), DriftReport.id.desc())
        .limit(1)
    )
    if report is None:
        raise HTTPException(404, "No drift report for the deployed model")
    return report


@router.get("")
def latest_drift(request: Request, db: Database) -> LatestDrift:
    return latest_payload(db, latest_report(request, db))


@router.get("/history")
def drift_history(
    db: Database,
    limit: Limit = 50,
    offset: Offset = 0,
    start: AwareDatetime | None = None,
    end: AwareDatetime | None = None,
) -> Page[ReportSummary]:
    try:
        start = start.astimezone(timezone.utc) if start is not None else None
        end = end.astimezone(timezone.utc) if end is not None else None
    except OverflowError as exc:
        raise HTTPException(422, "History bounds must be representable in UTC") from exc
    filters = []
    if start is not None and end is not None and start >= end:
        raise HTTPException(422, "start must be before end")
    if start is not None:
        filters.append(DriftReport.window_end >= start)
    if end is not None:
        filters.append(DriftReport.window_end < end)
    reports = db.scalars(
        select(DriftReport)
        .where(*filters)
        .order_by(DriftReport.window_end.desc(), DriftReport.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return Page(
        items=[ReportSummary.model_validate(report) for report in reports],
        total=db.scalar(select(func.count()).select_from(DriftReport).where(*filters)),
        limit=limit,
        offset=offset,
    )


@router.get("/features")
def drift_features(
    request: Request,
    db: Database,
    report_id: ReportID | None = None,
    status: Status | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
) -> Page[FeatureComparison]:
    if report_id is None:
        report_id = latest_report(request, db).id
    report = db.get(DriftReport, report_id)
    if report is None:
        raise HTTPException(404, "Drift report not found")
    filters = [DriftFeatureResult.report_id == report_id]
    if status is not None:
        filters.append(DriftFeatureResult.status == status)
    metrics = db.scalars(
        select(DriftFeatureResult.metrics)
        .where(*filters)
        .order_by(DriftFeatureResult.position)
        .limit(limit)
        .offset(offset)
    )
    return Page(
        items=[
            FeatureComparison(
                **row,
                report_id=report_id,
                window_start=report.window_start,
                window_end=report.window_end,
            )
            for row in metrics
        ],
        total=db.scalar(
            select(func.count()).select_from(DriftFeatureResult).where(*filters)
        ),
        limit=limit,
        offset=offset,
    )


@router.post("/analyze", status_code=201)
def analyze(window: Window, request: Request, db: Database) -> LatestDrift:
    policy = request.app.state.drift_policy
    if (
        not policy.local_analysis
        or not request.client
        or request.client.host not in {"127.0.0.1", "::1"}
    ):
        raise HTTPException(403, "Drift analysis is enabled only for local development")
    now = datetime.now(timezone.utc)
    cutoff = now - RETENTION
    if window.start < cutoff or window.end > now:
        raise HTTPException(422, "Choose a window within the last 24 hours")
    identity = model_identity(request.app.state.predictor)
    reference = load_reference(ROOT / REFERENCE_PATH, identity)
    key = model_key(identity)
    reference_id = reference_digest(reference)

    with db.begin():
        rows = list(
            db.scalars(
                select(DriftSample.values).where(
                    DriftSample.model_key == key,
                    DriftSample.captured_at >= window.start,
                    DriftSample.captured_at < window.end,
                    DriftSample.source == policy.source,
                )
            )
        )
        results = assess(reference, rows, **policy.thresholds())
        drifted = sum(result.status == "drifted" for result in results)
        status = (
            "drifted"
            if drifted
            else (
                "stable"
                if any(result.status == "stable" for result in results)
                else "insufficient_data"
            )
        )
        stmt = upsert_for(db)(DriftReference).values(
            id=reference_id,
            model_key=key,
            created_at=reference.created_at,
            metadata_json=reference.model_dump(mode="json", exclude={"features"}),
        )
        db.execute(stmt.on_conflict_do_nothing(index_elements=[DriftReference.id]))
        report = DriftReport(
            reference_id=reference_id,
            window_start=window.start,
            window_end=window.end,
            sample_count=len(rows),
            status=status,
            drifted_feature_count=drifted,
            source=policy.source,
            policy=policy.thresholds(),
            created_at=now,
        )
        db.add(report)
        db.flush()
        db.add_all(
            [
                DriftFeatureResult(
                    report_id=report.id,
                    position=i,
                    status=result.status,
                    metrics=result.model_dump(),
                )
                for i, result in enumerate(results)
            ]
        )
        db.flush()
        db.execute(delete(DriftSample).where(DriftSample.captured_at < cutoff))
        db.execute(
            delete(DriftReport).where(DriftReport.created_at < now - REPORT_RETENTION)
        )
        return latest_payload(db, report)
