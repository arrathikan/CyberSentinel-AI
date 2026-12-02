
"""
CyberAgent AI prediction API.

POST /api/v1/predict
GET  /api/v1/model-info
"""

from typing import Annotated

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field, FiniteFloat


from backend.app.api.correlation import FlowMetadata
from backend.app.api.drift import capture_sample
from backend.app.ml.drift import model_identity
from backend.app.api.records import Database
from backend.app.services.prediction_service import persist_predictions


router = APIRouter(prefix="/api/v1", tags=["Predictions"])


class PredictionRequest(BaseModel):
    features: dict[str, Annotated[FiniteFloat, Field(strict=True)] | None] = Field(
        description="CICFlowMeter-compatible feature values"
    )
    metadata: FlowMetadata | None = None


class PredictionResponse(BaseModel):
    prediction_id: int
    alert_id: int | None
    model: str
    prediction: int
    label: str
    attack_score: float
    threshold: float


@router.get("/model-info")
def get_model_info(request: Request):
    predictor = request.app.state.predictor

    return {
        "model": predictor.model_name,
        "feature_count": len(predictor.features),
        "required_features": predictor.features,
        "threshold": predictor.threshold,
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
    predictor = request.app.state.predictor

    try:
        result = predictor.predict(payload.features)

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    with db.begin():
        response = PredictionResponse(**persist_predictions(
            db, predictor.model_version, [result], [payload.metadata],
            request.app.state.severity_policy, request.app.state.correlation_policy,
        )[0])

    drift_policy = request.app.state.drift_policy
    if drift_policy.collect:
        capture_sample(
            db, response.prediction_id, model_identity(predictor), payload.features,
            drift_policy.source,
        )
    return response
