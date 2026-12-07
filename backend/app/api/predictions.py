"""
CyberAgent AI prediction API.

POST /api/v1/predict
GET  /api/v1/model-info
"""

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field, FiniteFloat
from starlette.requests import ClientDisconnect

from backend.app.api.correlation import FlowMetadata
from backend.app.api.drift import capture_sample
from backend.app.api.records import Database, UtcDatetime
from backend.app.ml.drift import model_identity
from backend.app.ml.inference import MAX_FEATURE_VALUE
from backend.app.services.prediction_service import persist_predictions


class BoundedPredictionRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def bounded(request: Request):
            if request.method != "POST":
                return await handler(request)
            body = bytearray()
            try:
                async with asyncio.timeout(15):
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > 262_144:
                            raise HTTPException(413, "Prediction body exceeds 256 KiB.")
                        body.extend(chunk)
            except TimeoutError as exc:
                raise HTTPException(408, "Prediction upload timed out.") from exc
            except ClientDisconnect as exc:
                raise HTTPException(400, "Prediction upload was interrupted.") from exc

            async def receive():
                return {"type": "http.request", "body": bytes(body), "more_body": False}

            return await handler(Request(request.scope, receive))

        return bounded


router = APIRouter(
    prefix="/api/v1", tags=["Predictions"], route_class=BoundedPredictionRoute
)


FeatureValue = Annotated[
    FiniteFloat, Field(strict=True, ge=-MAX_FEATURE_VALUE, le=MAX_FEATURE_VALUE)
]


class PredictionRequest(BaseModel):
    features: dict[str, FeatureValue | None] = Field(
        description="CICFlowMeter-compatible feature values"
    )
    metadata: FlowMetadata | None = None


class ManualPredictionRequest(BaseModel):
    features: dict[str, FeatureValue] = Field(
        description="Complete CICFlowMeter-compatible numeric feature values"
    )
    metadata: FlowMetadata | None = None


class PredictionResponse(BaseModel):
    prediction_id: int
    alert_id: int | None
    created_at: UtcDatetime
    input_source: Literal["manual", "api"]
    model: str
    prediction: int
    label: str
    attack_score: float
    threshold: float


@router.get("/model-info")
def get_model_info(request: Request):
    predictor = request.app.state.predictor
    capture_configured = request.app.state.monitoring.settings.configured()

    return {
        "model": predictor.model_name,
        "feature_count": len(predictor.features),
        "required_features": predictor.features,
        "threshold": predictor.threshold,
        "live_monitoring": {
            "available": capture_configured,
            "reason": "operator_access_required" if capture_configured else "collector_not_configured",
        },
        "csv_limits": request.app.state.batch_limits.model_dump(),
    }


@router.post(
    "/predict",
    response_model=PredictionResponse,
)
def predict(
    payload: PredictionRequest,
    request: Request,
    db: Database,
):
    return predict_record(payload, request, db, "api")


@router.post("/predict/manual", response_model=PredictionResponse)
def predict_manual(payload: ManualPredictionRequest, request: Request, db: Database):
    return predict_record(payload, request, db, "manual")


def predict_record(
    payload: PredictionRequest | ManualPredictionRequest,
    request: Request,
    db: Database,
    input_source: Literal["manual", "api"],
) -> PredictionResponse:
    predictor = request.app.state.predictor

    try:
        result = predictor.predict(payload.features)

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    with db.begin():
        response = PredictionResponse(
            **persist_predictions(
                db,
                predictor.model_version,
                [result],
                [payload.metadata],
                request.app.state.severity_policy,
                request.app.state.correlation_policy,
                input_source=input_source,
            )[0]
        )

    drift_policy = request.app.state.drift_policy
    if drift_policy.collect:
        capture_sample(
            db,
            response.prediction_id,
            model_identity(predictor),
            payload.features,
            drift_policy.source,
        )
    return response
