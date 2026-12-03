"""Operator-only file diagnostics. PCAP inference remains gated on feature parity."""

import csv
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from time import perf_counter
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.api.batches import TOKEN
from backend.app.api.predictions import PredictionResponse
from backend.app.api.records import AlertID, Database, Limit, Offset, Page, UtcDatetime
from backend.app.api.uploads import read_upload
from backend.app.database.models import PcapAnalysis, PcapFlow

WORKER = Path(__file__).resolve().parents[1] / "services" / "pcap_extraction.py"
MANIFEST = json.loads(
    WORKER.with_name("pcap_manifest.json").read_text(encoding="utf-8")
)
EXTENSIONS = tuple(f".{name}" for name in MANIFEST["formats"])
WORKER_TIMEOUT_SECONDS = 6
bearer = HTTPBearer(auto_error=False)


class PcapLimits(BaseModel):
    max_bytes: int = Field(default=2_097_152, ge=256, le=8_388_608)
    max_packets: int = Field(default=20_000, ge=1, le=50_000)
    max_flows: int = Field(default=1000, ge=1, le=4000)
    max_saved_analyses: int = Field(default=250, ge=1, le=1000)

    @classmethod
    def from_environment(cls):
        return cls.model_validate(
            {
                name: os.environ[f"PCAP_{name.upper()}"]
                for name in cls.model_fields
                if f"PCAP_{name.upper()}" in os.environ
            }
        )


def error(status: int, code: str, message: str, headers=None):
    return HTTPException(status, {"code": code, "message": message}, headers=headers)


def require_operator(
    request: Request,
    response: Response,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
):
    response.headers["Cache-Control"] = "no-store"
    expected = os.getenv("PCAP_ANALYSIS_TOKEN", "")
    if os.getenv("APP_ENV") != "development" or not TOKEN.fullmatch(expected):
        raise error(503, "pcap_disabled", "PCAP diagnostics are disabled.")
    if not request.client or request.client.host not in {"127.0.0.1", "::1"}:
        raise error(
            403, "pcap_local_only", "PCAP diagnostics require a local connection."
        )
    if (
        credentials is None
        or not TOKEN.fullmatch(credentials.credentials)
        or not secrets.compare_digest(credentials.credentials, expected)
    ):
        raise error(
            401,
            "pcap_token_required",
            "A PCAP operator token is required.",
            {"WWW-Authenticate": "Bearer"},
        )


router = APIRouter(
    prefix="/api/v1/traffic/pcap",
    tags=["PCAP diagnostics"],
    dependencies=[Depends(require_operator)],
)


class Compatibility(BaseModel):
    status: Literal["incompatible"] = "incompatible"
    reason: str
    model: str
    model_version: str | None
    model_artifact_sha256: str
    required_features: list[str]


class PacketCounts(BaseModel):
    total_packets: int
    unsupported_packets: int
    incomplete_headers: int
    truncated_frames: int
    out_of_order_packets: int


class AnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    original_filename: str
    capture_format: Literal["pcap", "pcapng"]
    created_at: UtcDatetime
    duration_ms: int
    status: Literal["incompatible"]
    extractor_version: str
    compatibility: Compatibility
    packet_counts: PacketCounts
    extracted_flows: int
    incomplete_flows: int
    compatible_flows: Literal[0] = 0
    analyzed_flows: Literal[0] = 0
    attack_predictions: Literal[0] = 0
    benign_predictions: Literal[0] = 0


class DiagnosticFlow(BaseModel):
    flow_number: int
    protocol: Literal["tcp", "udp"]
    source: str
    destination: str
    source_port: int
    destination_port: int
    started_at: UtcDatetime
    ended_at: UtcDatetime
    duration_us: int
    forward_packets: int
    reverse_packets: int
    forward_wire_bytes: int
    reverse_wire_bytes: int
    close_reason: Literal[
        "capture_end", "tcp_reset", "tcp_fin", "idle_timeout", "active_timeout"
    ]
    incomplete: bool


class PredictionPage(Page[PredictionResponse]):
    status: Literal["incompatible"] = "incompatible"


def compatibility(predictor):
    # No model is approved. Diagnostics have units distinct from a trained feature vector.
    return Compatibility(
        reason=MANIFEST["feature_parity"],
        model=predictor.model_name,
        model_version=predictor.model_version,
        model_artifact_sha256=predictor.artifact_sha256,
        required_features=list(predictor.features),
    )


@router.get("/capabilities")
def capabilities(request: Request):
    state = request.app.state
    return {
        "limits": state.pcap_limits.model_dump(),
        "extractor": MANIFEST,
        "compatibility": compatibility(state.predictor),
    }


def extract(raw: bytes, extension: str, limits: PcapLimits):
    try:
        with (
            TemporaryDirectory(prefix="cybersentinel-pcap-") as workspace,
            TemporaryFile(dir=workspace) as output,
        ):
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(WORKER),
                    extension,
                    str(limits.max_packets),
                    str(limits.max_flows),
                    str(limits.max_bytes),
                ],
                cwd=workspace,
                env={"TMPDIR": workspace},
                input=raw,
                stdout=output,
                stderr=subprocess.DEVNULL,
                timeout=WORKER_TIMEOUT_SECONDS,
                check=False,
            )
            if completed.returncode:
                raise error(
                    503,
                    "parser_failed",
                    "The isolated capture parser could not finish.",
                )
            output.seek(0)
            result = json.load(output)
    except subprocess.TimeoutExpired as exc:
        raise error(
            408, "parser_timeout", "Capture processing exceeded its time limit."
        ) from exc
    except (OSError, ValueError) as exc:
        raise error(
            503, "parser_failed", "The isolated capture parser could not finish."
        ) from exc
    if failure := result.get("error"):
        status = {
            "unsupported_capture": 415,
            "upload_limit": 413,
            "packet_limit": 413,
            "flow_limit": 413,
        }.get(failure["code"], 422)
        raise error(status, failure["code"], failure["message"])
    return PacketCounts.model_validate(result["packets"]), [
        DiagnosticFlow.model_validate(flow) for flow in result["flows"]
    ]


def replay(db: Session, key: str, digest: str, capture_format: str):
    analysis = db.scalar(select(PcapAnalysis).where(PcapAnalysis.request_key == key))
    if analysis is not None and (analysis.digest, analysis.capture_format) != (
        digest,
        capture_format,
    ):
        raise error(
            409,
            "idempotency_conflict",
            "Use a new idempotency key for a different capture.",
        )
    return AnalysisSummary.model_validate(analysis) if analysis is not None else None


def check_storage_capacity(db: Session, maximum: int):
    if db.scalar(select(func.count()).select_from(PcapAnalysis)) >= maximum:
        raise error(
            409,
            "analysis_capacity",
            "PCAP diagnostic storage is full. Contact the database operator.",
        )


def process_upload(db, state, filename, raw, key):
    started = perf_counter()
    created_at = datetime.now(UTC)
    digest = hashlib.sha256(raw).hexdigest()
    extension = Path(filename).suffix
    capture_format = extension[1:]
    with db.begin():
        existing = replay(db, key, digest, capture_format)
        if existing is not None:
            return existing, False
        check_storage_capacity(db, state.pcap_limits.max_saved_analyses)
    packets, flows = extract(raw, extension, state.pcap_limits)
    analysis = PcapAnalysis(
        request_key=key,
        digest=digest,
        original_filename=filename,
        capture_format=capture_format,
        created_at=created_at,
        duration_ms=round((perf_counter() - started) * 1000),
        status="incompatible",
        extractor_version=MANIFEST["version"],
        compatibility=compatibility(state.predictor).model_dump(mode="json"),
        packet_counts=packets.model_dump(),
        extracted_flows=len(flows),
        incomplete_flows=sum(flow.incomplete for flow in flows),
    )
    try:
        with db.begin():
            if db.get_bind().dialect.name == "postgresql":
                db.execute(text("SET LOCAL statement_timeout = '5s'"))
                db.execute(text("SELECT pg_advisory_xact_lock(424173, 2)"))
            existing = replay(db, key, digest, capture_format)
            if existing is not None:
                return existing, False
            check_storage_capacity(db, state.pcap_limits.max_saved_analyses)
            db.add(analysis)
            db.flush()
            db.add_all(
                [
                    PcapFlow(
                        analysis_id=analysis.id,
                        flow_number=flow.flow_number,
                        protocol=flow.protocol,
                        diagnostics=flow.model_dump(
                            mode="json", exclude={"flow_number", "protocol"}
                        ),
                    )
                    for flow in flows
                ]
            )
            summary = AnalysisSummary.model_validate(analysis)
    except IntegrityError:
        with db.begin():
            existing = replay(db, key, digest, capture_format)
        if existing is not None:
            return existing, False
        raise
    return summary, True


@router.post(
    "/upload",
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
                    }
                }
            },
        },
    },
)
async def upload(
    request: Request,
    response: Response,
    db: Database,
    idempotency_key: Annotated[UUID, Header()],
) -> AnalysisSummary:
    state = request.app.state
    if state.pcap_upload.locked():
        raise error(
            429,
            "parser_busy",
            "A capture is already being processed. Try again shortly.",
            {"Retry-After": "2"},
        )
    async with state.pcap_upload:
        try:
            filename, raw = await read_upload(
                request, state.pcap_limits.max_bytes, "PCAP", EXTENSIONS
            )
        except HTTPException as exc:
            raise error(exc.status_code, "invalid_upload", exc.detail) from exc
        summary, created = await run_in_threadpool(
            process_upload, db, state, filename, raw, str(idempotency_key)
        )
    if not created:
        response.status_code = 200
    return summary


def get_analysis(db: Session, analysis_id: int):
    analysis = db.get(PcapAnalysis, analysis_id)
    if analysis is None:
        raise error(404, "analysis_not_found", "PCAP analysis not found.")
    return analysis


@router.get("/{analysis_id}")
def detail(analysis_id: AlertID, db: Database) -> AnalysisSummary:
    return AnalysisSummary.model_validate(get_analysis(db, analysis_id))


@router.get("/{analysis_id}/flows")
def list_flows(
    analysis_id: AlertID,
    db: Database,
    limit: Limit = 20,
    offset: Offset = 0,
    protocol: Annotated[Literal["tcp", "udp"] | None, Query()] = None,
) -> Page[DiagnosticFlow]:
    get_analysis(db, analysis_id)
    query = select(PcapFlow).where(PcapFlow.analysis_id == analysis_id)
    if protocol is not None:
        query = query.where(PcapFlow.protocol == protocol)
    return Page(
        items=[
            DiagnosticFlow(
                flow_number=row.flow_number, protocol=row.protocol, **row.diagnostics
            )
            for row in db.scalars(
                query.order_by(PcapFlow.flow_number).limit(limit).offset(offset)
            )
        ],
        total=db.scalar(select(func.count()).select_from(query.subquery())),
        limit=limit,
        offset=offset,
    )


@router.get("/{analysis_id}/results")
def results(
    analysis_id: AlertID, db: Database, limit: Limit = 20, offset: Offset = 0
) -> PredictionPage:
    get_analysis(db, analysis_id)
    return PredictionPage(items=[], total=0, limit=limit, offset=offset)


@router.get("/{analysis_id}/export")
def export(analysis_id: AlertID, db: Database) -> Response:
    get_analysis(db, analysis_id)
    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(DiagnosticFlow.model_fields))
    writer.writeheader()
    query = (
        select(PcapFlow)
        .where(PcapFlow.analysis_id == analysis_id)
        .order_by(PcapFlow.flow_number)
    )
    for row in db.scalars(query):
        # These fields contain only numbers, pseudonyms, UTC timestamps and fixed labels.
        writer.writerow(
            {
                "flow_number": row.flow_number,
                "protocol": row.protocol,
                **row.diagnostics,
            }
        )
    return Response(
        output.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="pcap-{analysis_id}-diagnostics.csv"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )
