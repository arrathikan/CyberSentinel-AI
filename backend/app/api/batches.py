"""Local, authorized CSV prediction with atomic publication and safe export."""

import asyncio
import csv
import hashlib
import io
import os
import re
import secrets
from datetime import datetime, timezone
from time import perf_counter
from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, computed_field
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import parse_options_header
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect

from backend.app.api.drift import capture_samples
from backend.app.api.records import Database, Limit, Offset, Page, UtcDatetime
from backend.app.database.models import (
    BatchPredictionRow,
    Prediction,
    PredictionBatch,
    SecurityAlert,
)
from backend.app.ml.batch_csv import parse_csv
from backend.app.ml.drift import model_identity
from backend.app.services.prediction_service import persist_predictions

bearer = HTTPBearer(auto_error=False)
TOKEN = re.compile(r"[A-Za-z0-9_\-]{32,128}")


class BatchLimits(BaseModel):
    max_bytes: int = Field(default=262_144, ge=256, le=2_097_152)
    max_rows: int = Field(default=500, ge=1, le=1000)

    @classmethod
    def from_environment(cls):
        return cls.model_validate(
            {
                name: os.environ[f"BATCH_{name.upper()}"]
                for name in cls.model_fields
                if f"BATCH_{name.upper()}" in os.environ
            }
        )


def require_batch_access(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    response.headers["Cache-Control"] = "no-store"
    expected = os.getenv("BATCH_PREDICTION_TOKEN", "")
    if os.getenv("APP_ENV") != "development" or not TOKEN.fullmatch(expected):
        raise HTTPException(503, "Batch prediction is disabled.")
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise HTTPException(403, "Batch prediction requires a local connection.")
    if (
        credentials is None
        or not TOKEN.fullmatch(credentials.credentials)
        or not secrets.compare_digest(credentials.credentials, expected)
    ):
        raise HTTPException(
            401,
            "A batch operator token is required.",
            headers={"WWW-Authenticate": "Bearer"},
        )


router = APIRouter(
    prefix="/api/v1/predict",
    tags=["Batch predictions"],
    dependencies=[Depends(require_batch_access)],
)
BatchID = Annotated[int, Path(ge=1, le=2147483647)]


class BatchSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    original_filename: str
    model_name: str
    model_version: str | None
    threshold: float
    total_rows: int
    processed_rows: int
    attack_count: int
    failed_rows: int
    status: Literal["completed"]
    duration_ms: int
    created_at: UtcDatetime
    completed_at: UtcDatetime

    @computed_field
    @property
    def benign_count(self) -> int:
        return self.processed_rows - self.attack_count


class BatchResult(BaseModel):
    created_at: UtcDatetime
    input_source: Literal["csv"] = "csv"
    row_number: int
    prediction_id: int
    alert_id: int | None
    prediction: int
    label: str
    attack_score: float
    model: str
    threshold: float


async def read_upload(request: Request, max_bytes: int) -> tuple[str, bytes]:
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "multipart/form-data"
    ):
        raise HTTPException(415, "Upload a CSV file using multipart/form-data.")

    # Bound the entire envelope before Starlette can spool any uploaded file.
    envelope_limit = max_bytes + 16_384
    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not re.fullmatch(r"[0-9]{1,10}", content_length):
            raise HTTPException(400, "Invalid CSV request length.")
        if int(content_length) > envelope_limit:
            raise HTTPException(413, "CSV request exceeds the upload limit.")
    body = bytearray()
    try:
        async with asyncio.timeout(15):
            async for chunk in request.stream():
                if len(body) + len(chunk) > envelope_limit:
                    raise HTTPException(413, "CSV request exceeds the upload limit.")
                body.extend(chunk)
    except TimeoutError as exc:
        raise HTTPException(408, "CSV upload timed out.") from exc
    except ClientDisconnect as exc:
        raise HTTPException(400, "CSV upload was interrupted.") from exc

    _, options = parse_options_header(request.headers["content-type"])
    boundary = options.get(b"boundary", b"")
    if not 1 <= len(boundary) <= 70 or not body.rstrip(b"\r\n").endswith(
        b"--" + boundary + b"--"
    ):
        raise HTTPException(400, "Incomplete or invalid multipart CSV upload.")

    async def bounded_body():
        yield bytes(body)

    parser = MultiPartParser(request.headers, bounded_body(), max_files=1, max_fields=0)
    # The envelope is already bounded. Keep the parser's file buffer in memory.
    parser.max_file_size = envelope_limit
    try:
        form = await parser.parse()
    except (MultiPartException, MultipartParseError) as exc:
        raise HTTPException(400, "Invalid multipart CSV upload.") from exc
    try:
        upload = form.get("file")
        if not isinstance(upload, UploadFile):
            raise HTTPException(422, "Use the multipart file field named file.")
        filename = (upload.filename or "").replace("\\", "/").rsplit("/", 1)[-1]
        if not filename.lower().endswith(".csv"):
            raise HTTPException(415, "Only .csv files are supported.")
        raw = await upload.read(max_bytes + 1)
    finally:
        await form.close()
    if len(raw) > max_bytes:
        raise HTTPException(413, "CSV file exceeds the upload limit.")
    safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", filename[:-4]).strip("._-")[:116]
    return f"{safe_name or 'upload'}.csv", raw


def existing_batch(db: Session, key: UUID, digest: str) -> PredictionBatch | None:
    existing = db.scalar(
        select(PredictionBatch).where(PredictionBatch.request_key == str(key))
    )
    if existing is not None and existing.digest != digest:
        raise HTTPException(409, "This idempotency key was used with a different file.")
    return existing


def process_batch(
    db: Session, state, filename: str, raw: bytes, key: UUID, max_rows: int
):
    digest = hashlib.sha256(raw).hexdigest()
    with db.begin():
        existing = existing_batch(db, key, digest)
        if existing is not None:
            return BatchSummary.model_validate(existing), False

    started = perf_counter()
    created_at = datetime.now(timezone.utc)
    predictor = state.predictor
    try:
        rows = parse_csv(raw, list(predictor.features), max_rows)
        output = predictor.predict_many([row.features for row in rows])
    except OverflowError as exc:
        raise HTTPException(413, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc

    with db.begin():
        if db.get_bind().dialect.name == "postgresql":
            db.execute(text("SET LOCAL statement_timeout = '8s'"))
            # Preserve lock order across multi-key correlation batches.
            db.execute(text("SELECT pg_advisory_xact_lock(424173, 1)"))
        existing = existing_batch(db, key, digest)
        if existing is not None:
            return BatchSummary.model_validate(existing), False

        saved = persist_predictions(
            db,
            predictor.model_version,
            output,
            [row.metadata for row in rows],
            state.severity_policy,
            state.correlation_policy,
            input_source="csv",
        )
        batch = PredictionBatch(
            request_key=str(key),
            digest=digest,
            original_filename=filename,
            model_name=predictor.model_name,
            model_version=predictor.model_version,
            threshold=predictor.threshold,
            total_rows=len(rows),
            processed_rows=len(saved),
            attack_count=sum(item["prediction"] for item in saved),
            failed_rows=0,
            status="completed",
            duration_ms=round((perf_counter() - started) * 1000),
            created_at=created_at,
            completed_at=datetime.now(timezone.utc),
        )
        db.add(batch)
        db.flush()
        db.add_all(
            [
                BatchPredictionRow(
                    batch_id=batch.id,
                    row_number=index,
                    prediction_id=item["prediction_id"],
                )
                for index, item in enumerate(saved, start=1)
            ]
        )
        summary = BatchSummary.model_validate(batch)

    if state.drift_policy.collect:
        capture_samples(
            db,
            model_identity(predictor),
            [
                (item["prediction_id"], row.features)
                for item, row in zip(saved, rows, strict=True)
            ],
            state.drift_policy.source,
        )
    return summary, True


@router.post(
    "/batch",
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["file"],
                        "properties": {"file": {"type": "string", "format": "binary"}},
                    },
                }
            },
        }
    },
)
async def upload_batch(
    request: Request,
    response: Response,
    db: Database,
    idempotency_key: Annotated[UUID, Header()],
) -> BatchSummary:
    limits = request.app.state.batch_limits
    filename, raw = await read_upload(request, limits.max_bytes)
    summary, created = await run_in_threadpool(
        process_batch,
        db,
        request.app.state,
        filename,
        raw,
        idempotency_key,
        limits.max_rows,
    )
    if not created:
        response.status_code = 200
    return summary


@router.get("/batches")
def list_batches(
    db: Database, limit: Limit = 20, offset: Offset = 0
) -> Page[BatchSummary]:
    rows = db.scalars(
        select(PredictionBatch)
        .order_by(PredictionBatch.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return Page(
        items=[BatchSummary.model_validate(row) for row in rows],
        total=db.scalar(select(func.count()).select_from(PredictionBatch)),
        limit=limit,
        offset=offset,
    )


def get_batch(db: Session, batch_id: int) -> PredictionBatch:
    row = db.get(PredictionBatch, batch_id)
    if row is None:
        raise HTTPException(404, "Batch not found.")
    return row


@router.get("/batches/{batch_id}")
def batch_detail(batch_id: BatchID, db: Database) -> BatchSummary:
    return BatchSummary.model_validate(get_batch(db, batch_id))


def result_query(*filters):
    return (
        select(BatchPredictionRow.row_number, Prediction, SecurityAlert.id)
        .join(Prediction, BatchPredictionRow.prediction_id == Prediction.id)
        .outerjoin(SecurityAlert, SecurityAlert.prediction_id == Prediction.id)
        .where(*filters)
        .order_by(BatchPredictionRow.row_number)
    )


@router.get("/batches/{batch_id}/results")
def batch_results(
    batch_id: BatchID,
    db: Database,
    limit: Limit = 20,
    offset: Offset = 0,
    prediction: Annotated[int | None, Query(ge=0, le=1)] = None,
    row_number: Annotated[int | None, Query(ge=1, le=1000)] = None,
) -> Page[BatchResult]:
    get_batch(db, batch_id)
    filters = [BatchPredictionRow.batch_id == batch_id]
    if prediction is not None:
        filters.append(Prediction.prediction == prediction)
    if row_number is not None:
        filters.append(BatchPredictionRow.row_number == row_number)
    rows = db.execute(result_query(*filters).limit(limit).offset(offset))
    total = db.scalar(
        select(func.count())
        .select_from(BatchPredictionRow)
        .join(Prediction)
        .where(*filters)
    )
    return Page(
        items=[
            BatchResult(
                row_number=index,
                created_at=record.created_at,
                prediction_id=record.id,
                alert_id=alert_id,
                prediction=record.prediction,
                label=record.label,
                attack_score=record.attack_score,
                model=record.model_name,
                threshold=record.threshold,
            )
            for index, record, alert_id in rows
        ],
        total=total,
        limit=limit,
        offset=offset,
    )


def spreadsheet_safe(value: str) -> str:
    if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + value
    return value


@router.get("/batches/{batch_id}/export")
def export_batch(batch_id: BatchID, db: Database) -> Response:
    batch = get_batch(db, batch_id)
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(
        (
            "row_number",
            "prediction_id",
            "alert_id",
            "label",
            "attack_score",
            "model",
            "threshold",
        )
    )
    for index, record, alert_id in db.execute(
        result_query(BatchPredictionRow.batch_id == batch_id)
    ):
        writer.writerow(
            (
                index,
                record.id,
                alert_id,
                record.label,
                record.attack_score,
                spreadsheet_safe(batch.model_name),
                batch.threshold,
            )
        )
    return Response(
        content=stream.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="batch-{batch_id}-results.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
