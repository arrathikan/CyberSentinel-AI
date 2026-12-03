import asyncio
import csv
import io
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import event, func, select
from sqlalchemy.orm import Session

from backend.app.api.batches import BatchLimits, spreadsheet_safe
from backend.app.api.correlation import CorrelationPolicy
from backend.app.database.models import (
    BatchPredictionRow,
    DriftSample,
    IncidentAlert,
    Prediction,
    PredictionBatch,
    SecurityAlert,
)
from backend.app.main import app
from backend.app.ml.batch_csv import parse_csv
from backend.tests.test_prediction_alerts import client_and_engine as prediction_fixture

client_and_engine = prediction_fixture
TOKEN = "b" * 64


@pytest.fixture
def batch_api(client_and_engine, monkeypatch):
    _, engine = client_and_engine
    predictor = app.state.predictor
    monkeypatch.setattr(predictor, "threshold", 0.5, raising=False)
    monkeypatch.setattr(
        predictor,
        "predict_many",
        lambda rows: [
            predictor.predict(
                {"score": row["score"] if row["score"] is not None else 0.2}
            )
            for row in rows
        ],
        raising=False,
    )
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("BATCH_PREDICTION_TOKEN", TOKEN)
    monkeypatch.setattr(
        app.state, "batch_limits", BatchLimits(max_bytes=512, max_rows=4)
    )

    async def send(method, path, *, remote=False, authorized=True, **kwargs):
        headers = kwargs.pop("headers", {})
        if authorized:
            headers["Authorization"] = f"Bearer {TOKEN}"
        transport = httpx.ASGITransport(
            app=app, client=("192.0.2.20" if remote else "127.0.0.1", 1234)
        )
        async with httpx.AsyncClient(
            transport=transport, base_url="http://test"
        ) as client:
            return await client.request(
                method, f"/api/v1/predict{path}", headers=headers, **kwargs
            )

    return send, engine


def upload(send, raw, name="flows.csv", key=None, **kwargs):
    return asyncio.run(
        send(
            "POST",
            "/batch",
            files={"file": (name, raw, "text/csv")},
            headers={"Idempotency-Key": key or str(uuid4())},
            **kwargs,
        )
    )


def test_schema_order_and_optional_columns():
    names = ["Flow Duration", "Destination Port"]
    rows = parse_csv(
        b'\xef\xbb\xbf"Flow Duration",Destination Port,binary_label\r\n,443,1\r\n',
        names,
        2,
    )
    assert list(rows[0].features) == names
    assert rows[0].features == {"Flow Duration": None, "Destination Port": 443}
    with pytest.raises(ValueError, match="order"):
        parse_csv(b"Destination Port,Flow Duration\n443,1\n", names, 2)


@pytest.mark.parametrize(
    ("data", "status"),
    [
        (b"", 422),
        (b"score\n", 422),
        (b"other\n1", 422),
        (b"score,score\n0,1", 422),
        (b"score,other\n1,1", 422),
        (b"score\nNaN", 422),
        (b"score\n1e100", 422),
        (b'score\n"broken', 422),
        (b"score\n\xff", 422),
        (b"score,binary_label\n1,attack", 422),
        (b"score,destination_port\n1,-1", 422),
        (b"score\n" + b"1\n" * 5, 413),
        (b"x" * 513, 413),
        (b"x" * 18_000, 413),
    ],
)
def test_rejected_uploads_have_no_records(batch_api, data, status):
    send, engine = batch_api
    with Session(engine) as db:
        before = db.scalar(select(func.count()).select_from(PredictionBatch))
    assert upload(send, data).status_code == status
    with Session(engine) as db:
        assert db.scalar(select(func.count()).select_from(PredictionBatch)) == before


def test_batch_lifecycle_alerts_correlation_drift_and_export(batch_api, monkeypatch):
    send, engine = batch_api
    monkeypatch.setattr(app.state.drift_policy, "collect", True)
    monkeypatch.setenv(
        "INCIDENT_CORRELATION_SECRET", "synthetic-fixture-test-secret-for-batches"
    )
    monkeypatch.setattr(
        app.state, "correlation_policy", CorrelationPolicy.from_environment()
    )
    stamp = datetime.now(timezone.utc).isoformat()
    raw = (
        "score,source_ip,destination_ip,destination_port,protocol,observed_at\n"
        ",,,,,\n"
        f"0.99,192.0.2.30,198.51.100.30,443,tcp,{stamp}\n"
        f"0.98,192.0.2.30,198.51.100.30,443,tcp,{stamp}\n"
    ).encode()
    key = str(uuid4())
    response = upload(send, raw, "../../=test.csv", key)
    assert response.status_code == 201, response.text
    batch = response.json()
    assert batch["status"] == "completed" and batch["total_rows"] == 3
    assert batch["benign_count"] == 1 and batch["attack_count"] == 2
    assert batch["original_filename"] == "test.csv"
    replay = upload(send, raw, key=key)
    assert replay.status_code == 200 and replay.json()["id"] == batch["id"]
    assert upload(send, b"score\n0.6", key=key).status_code == 409
    path = f"/batches/{batch['id']}"
    assert asyncio.run(send("GET", path)).json() == batch
    assert (
        asyncio.run(send("GET", "/batches", params={"limit": 1})).json()["items"][0][
            "id"
        ]
        == batch["id"]
    )
    response = asyncio.run(
        send(
            "GET", f"{path}/results", params={"prediction": 1, "limit": 1, "offset": 1}
        )
    )
    assert response.status_code == 200
    row = response.json()["items"][0]
    assert response.json()["total"] == 2 and row["row_number"] == 3
    assert row["alert_id"] is not None
    assert row["input_source"] == "csv"
    assert (row["model"], row["threshold"]) == ("XGBoost", 0.5)
    assert (
        asyncio.run(send("GET", f"{path}/results", params={"row_number": 1})).json()[
            "items"
        ][0]["label"]
        == "Benign"
    )
    response = asyncio.run(send("GET", f"{path}/export"))
    exported = list(csv.DictReader(io.StringIO(response.text)))
    assert [row["row_number"] for row in exported] == ["1", "2", "3"]
    assert "attachment;" in response.headers["content-disposition"]
    assert "192.0.2.30" not in response.text
    with Session(engine) as db:
        links = db.scalars(
            select(BatchPredictionRow).where(BatchPredictionRow.batch_id == batch["id"])
        ).all()
        ids = [item.prediction_id for item in links]
        sources = db.scalars(select(Prediction.input_source).where(Prediction.id.in_(ids)))
        assert list(sources) == ["csv"] * 3
        assert (
            len(
                db.scalars(
                    select(DriftSample).where(DriftSample.prediction_id.in_(ids))
                ).all()
            )
            == 3
        )
        associations = db.scalars(
            select(IncidentAlert)
            .join(SecurityAlert)
            .where(SecurityAlert.prediction_id.in_(ids))
        ).all()
        assert (
            len(associations) == 2
            and len({member.incident_id for member in associations}) == 1
        )


def test_authorization_file_type_and_rollback(batch_api, monkeypatch):
    send, engine = batch_api
    assert upload(send, b"score\n0.99", authorized=False).status_code == 401
    assert upload(send, b"score\n0.99", remote=True).status_code == 403
    assert upload(send, b"score\n0.99", name="capture.pcap").status_code == 415
    assert (
        asyncio.run(
            send(
                "POST",
                "/batch",
                headers={
                    "Idempotency-Key": str(uuid4()),
                    "Content-Type": "multipart/form-data; boundary=test",
                },
                content=b"truncated",
            )
        ).status_code
        == 400
    )
    monkeypatch.setenv("APP_ENV", "production")
    assert asyncio.run(send("GET", "/batches")).status_code == 503
    monkeypatch.setenv("APP_ENV", "development")

    def counts():
        with Session(engine) as db:
            return [
                db.scalar(select(func.count()).select_from(model))
                for model in (
                    Prediction,
                    SecurityAlert,
                    PredictionBatch,
                    BatchPredictionRow,
                )
            ]

    def fail(mapper, connection, row):
        row.prediction_id = None

    before = counts()
    event.listen(BatchPredictionRow, "before_insert", fail)
    try:
        assert upload(send, b"score\n0.1\n0.99").status_code == 503
    finally:
        event.remove(BatchPredictionRow, "before_insert", fail)
    assert counts() == before
    assert spreadsheet_safe(" =SUM(1)") == "' =SUM(1)"


def test_concurrent_upload_replays_without_duplicate_predictions(batch_api):
    send, engine = batch_api
    if engine.dialect.name != "postgresql":
        pytest.skip("Requires PostgreSQL advisory lock")
    key = str(uuid4())

    async def submit():
        return await send(
            "POST",
            "/batch",
            files={"file": ("replay.csv", b"score\n0.95")},
            headers={"Idempotency-Key": key},
        )

    async def concurrent():
        return await asyncio.gather(submit(), submit())

    first, second = asyncio.run(concurrent())
    assert {first.status_code, second.status_code} == {200, 201}
    assert first.json()["id"] == second.json()["id"]
    with Session(engine) as db:
        assert (
            db.scalar(
                select(func.count())
                .select_from(BatchPredictionRow)
                .where(
                    BatchPredictionRow.batch_id == first.json()["id"],
                )
            )
            == 1
        )
