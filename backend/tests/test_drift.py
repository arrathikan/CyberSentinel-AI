import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import numpy as np
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.api.drift import REFERENCE_PATH, capture_sample, model_key
from backend.app.database.models import DriftFeatureResult, DriftReport, DriftSample
from backend.app.main import app
from backend.app.ml.drift import (
    ModelIdentity,
    assess,
    build_training_reference,
    model_identity,
)
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

client_and_engine = prediction_fixture


def training_partition(root):
    directory = root / "data/processed"
    directory.mkdir(parents=True)
    columns = ["constant,continuous,binary_label,second"]
    columns += [f"7,{i},0,{i * 2}" for i in range(200)]
    columns.append("7,invalid,1,")
    (directory / "train.csv").write_text("\n".join(columns))
    (directory / "validation.csv").write_text("deliberately incompatible")
    (directory / "test.csv").write_text("deliberately incompatible")


def test_training_only_and_distribution_statistics(tmp_path):
    training_partition(tmp_path)
    model = ModelIdentity(
        name="XGBoost",
        version=None,
        artifact_sha256="fixture",
        features=["continuous", "second", "constant"],
    )
    reference = build_training_reference(tmp_path, model)
    assert list(reference.features) == model.features
    assert reference.sample_count == 201
    assert reference.features["continuous"].counts[-1] == 1
    assert reference.features["constant"].edges == []
    policy = dict(
        minimum_samples=100, psi_threshold=0.25, alpha=0.05, minimum_ks_effect=0.10
    )
    stable = [[i + 0.1, i * 2 + 0.1, 7] for i in range(199)]
    stable.append([None, None, 7])
    results = assess(reference, stable, **policy)
    assert [result.status for result in results] == ["stable"] * 3
    assert results[0].ks_statistic < 0.02
    assert results[0].adjusted_p_value >= results[0].ks_p_value
    assert results[2].ks_p_value is None
    assert results[0].current_missing_count == 1

    shifted = [[i + 300.1, i * 2 + 600.1, 8] for i in range(200)]
    results = assess(reference, shifted, **policy)
    assert [result.status for result in results] == ["drifted"] * 3
    assert results[0].ks_statistic == 1
    assert results[0].adjusted_p_value <= 0.05
    assert all(np.isfinite(result.psi_score) for result in results)
    for rows in ([], stable[:99]):
        assert all(
            result.status == "insufficient_data"
            for result in assess(reference, rows, **policy)
        )


def test_capture_is_bounded_and_rejects_old_writers(client_and_engine):
    _, engine = client_and_engine
    identity = model_identity(app.state.predictor)
    with Session(engine) as db:
        captures = [(8400, 0.3), (12500, 0.4), (12500 + 4096, 0.7), (12500, 0.1)]
        for prediction_id, value in captures:
            capture_sample(db, prediction_id, identity, {"score": value}, "synthetic")
        row = db.get(DriftSample, 12500 % 4096)
        assert row.prediction_id == 12500 + 4096
        assert row.values == [0.7]


def test_monitoring_api_and_database(client_and_engine, tmp_path, monkeypatch):
    client, engine = client_and_engine
    training_partition(tmp_path)
    monkeypatch.setattr("backend.app.api.drift.ROOT", tmp_path)
    path = tmp_path / REFERENCE_PATH
    path.parent.mkdir()
    model = model_identity(app.state.predictor)
    baseline_model = model.model_copy(update={"features": ["continuous"]})
    baseline = build_training_reference(tmp_path, baseline_model)
    baseline.features = {"score": baseline.features["continuous"]}
    baseline.model = model

    def analyze(start, end):
        async def post():
            transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 12345))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as local:
                return await local.post(
                    "/api/v1/model/drift/analyze",
                    json={
                        "start": start.isoformat(),
                        "end": end.isoformat(),
                    },
                )

        return asyncio.run(post())

    now = datetime.now(timezone.utc)
    window = (now - timedelta(minutes=5), now - timedelta(seconds=1))
    policy = app.state.drift_policy
    assert analyze(*window).status_code == 403
    monkeypatch.setattr(policy, "local_analysis", True)
    monkeypatch.setattr(policy, "collect", True)
    monkeypatch.setattr(policy, "source", "synthetic")
    monkeypatch.setattr(policy, "minimum_samples", 20)
    assert analyze(*window).status_code == 503
    path.write_text(
        baseline.model_copy(
            update={
                "model": model.model_copy(update={"version": "older"}),
            }
        ).model_dump_json()
    )
    assert analyze(*window).status_code == 409
    path.write_text(baseline.model_dump_json())
    assert analyze(window[1], window[0]).status_code == 422

    assert (
        client.post("/api/v1/predict", json={"features": {"score": 0.1}}).status_code
        == 200
    )
    with Session(engine) as db:
        sample = db.scalar(
            select(DriftSample)
            .where(
                DriftSample.source == "synthetic",
                DriftSample.captured_at > now,
                DriftSample.values.is_not(None),
            )
            .order_by(DriftSample.captured_at.desc())
        )
        assert sample.values == [0.1]

    captured = now - timedelta(minutes=2)
    with Session(engine) as db, db.begin():
        for i in range(40):
            db.add(
                DriftSample(
                    slot=3000 + i,
                    prediction_id=3000 + i,
                    captured_at=captured,
                    model_key=model_key(model),
                    values=[300.1 + i],
                    source="synthetic",
                )
            )
    response = analyze(*window)
    assert response.status_code == 201
    report = response.json()["report"]
    assert report["status"] == "drifted" and report["source"] == "synthetic"
    assert response.json()["warning"]["features"][0]["feature_name"] == "score"
    report_id = report["id"]
    assert (
        client.get(
            "/api/v1/model/drift/history",
            params={"start": "0001-01-01T00:00:00+01:00"},
        ).status_code
        == 422
    )
    bounds = {
        "start": window[0].astimezone(timezone(timedelta(hours=5))).isoformat(),
        "end": now.astimezone(timezone(timedelta(hours=-4))).isoformat(),
    }
    filtered = client.get("/api/v1/model/drift/history", params=bounds).json()
    assert any(item["id"] == report_id for item in filtered["items"])
    assert client.get("/api/v1/model/drift").json()["report"]["id"] == report_id
    assert (
        client.get("/api/v1/model/drift/history?limit=1").json()["items"][0]["id"]
        == report_id
    )
    assert (
        client.get(
            "/api/v1/model/drift/history",
            params={
                "start": now.isoformat(),
            },
        ).json()["items"]
        == []
    )
    assert (
        client.get(
            "/api/v1/model/drift/features",
            params={
                "status": "drifted",
                "report_id": report_id,
            },
        ).json()["total"]
        == 1
    )
    with Session(engine) as db:
        assert db.get(DriftReport, report_id).status == "drifted"
        assert (
            db.scalar(
                select(func.count())
                .select_from(DriftFeatureResult)
                .where(
                    DriftFeatureResult.report_id == report_id,
                )
            )
            == 1
        )
