
"""
CyberAgent AI - FastAPI application.

Loads the selected machine learning model at startup.
"""

import logging
import os
from asyncio import Lock
from contextlib import asynccontextmanager
from math import ceil
from time import monotonic

from fastapi import FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from backend.app.api.batches import BatchLimits, router as batches_router
from backend.app.api.correlation import CorrelationPolicy
from backend.app.api.drift import DriftPolicy, router as drift_router
from backend.app.api.incidents import router as incidents_router
from backend.app.api.investigations import router as investigations_router
from backend.app.api.monitoring import router as monitoring_router
from backend.app.api.pcap import PcapLimits, router as pcap_router
from backend.app.api.predictions import router
from backend.app.api.records import router as records_router
from backend.app.api.severity import SeverityPolicy
from backend.app.api.threat_intelligence import router as threat_intelligence_router
from backend.app.database.session import check_db_health
from backend.app.ml.inference import CyberattackPredictor
from backend.app.services.monitoring import Settings as MonitoringSettings, Supervisor

PREDICTION_POST_PATHS = {
    "/api/v1/predict",
    "/api/v1/predict/manual",
    "/api/v1/predict/batch",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.batch_limits = BatchLimits.from_environment()
    app.state.pcap_limits = PcapLimits.from_environment()
    app.state.pcap_upload = Lock()
    app.state.correlation_policy = CorrelationPolicy.from_environment()
    app.state.drift_policy = DriftPolicy.from_environment()
    app.state.severity_policy = SeverityPolicy.from_environment()
    try:
        monitoring = MonitoringSettings.from_environment()
    except ValueError:
        logging.getLogger(__name__).warning("Live monitoring disabled by invalid configuration")
        monitoring = MonitoringSettings()
    app.state.monitoring = Supervisor(monitoring)
    app.state.prediction_posts_per_minute = int(
        os.getenv("PREDICTION_POSTS_PER_MINUTE", "120")
    )
    if app.state.prediction_posts_per_minute < 0:
        raise ValueError("PREDICTION_POSTS_PER_MINUTE must be nonnegative")
    app.state.prediction_window_end = 0.0
    app.state.prediction_posts = 0
    # Load the model once at application startup.
    app.state.predictor = CyberattackPredictor()

    try:
        yield
    finally:
        await app.state.monitoring.shutdown()
        del app.state.predictor


app = FastAPI(
    title="CyberAgent AI",
    description="AI-Powered Cyberattack Detection API",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(router)
app.include_router(batches_router)
app.include_router(pcap_router)
app.include_router(monitoring_router)
app.include_router(records_router)
app.include_router(incidents_router)
app.include_router(drift_router)
app.include_router(investigations_router)
app.include_router(threat_intelligence_router)


@app.middleware("http")
async def limit_prediction_posts(request: Request, call_next):
    state = request.app.state
    if (
        request.method == "POST"
        and request.url.path.rstrip("/") in PREDICTION_POST_PATHS
        and state.prediction_posts_per_minute
    ):
        now = monotonic()
        if now >= state.prediction_window_end:
            state.prediction_window_end = now + 60
            state.prediction_posts = 0
        if state.prediction_posts >= state.prediction_posts_per_minute:
            return JSONResponse(
                status_code=429,
                content={"detail": "Prediction request limit exceeded."},
                headers={"Retry-After": str(ceil(state.prediction_window_end - now))},
            )
        state.prediction_posts += 1
    response = await call_next(request)
    if request.url.path.startswith("/api/v1/threat-intelligence"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def handle_validation_error(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/api/v1/threat-intelligence"):
        return JSONResponse(
            status_code=422,
            content={"detail": "Enter one valid public IP or domain and supply valid lookup parameters."},
        )
    if request.url.path in {"/api/v1/predict", "/api/v1/predict/manual"}:
        # Validation errors can otherwise echo submitted network identifiers.
        errors = [
            {"loc": error["loc"], "msg": error["msg"], "type": error["type"]}
            for error in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": errors})
    return await request_validation_exception_handler(request, exc)


@app.exception_handler(SQLAlchemyError)
async def handle_database_error(request: Request, exc: SQLAlchemyError):
    logging.getLogger(__name__).error("Database request failed (%s)", type(exc).__name__)
    return JSONResponse(status_code=503, content={"detail": "Database operation failed"})


@app.get("/")
def home():
    return {
        "project": "CyberAgent AI",
        "message": "CyberAgent backend is running",
    }


@app.get("/health")
def health():
    db_health = check_db_health()
    return {
        "status": "ok",
        "model_loaded": True,
        "database": db_health,
    }
