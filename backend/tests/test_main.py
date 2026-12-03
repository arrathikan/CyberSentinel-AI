import pytest
from fastapi.testclient import TestClient

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.app.database.session import Base, get_db
from backend.app.main import app
from backend.app.ml.inference import CyberattackPredictor


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    engine = create_engine(f"sqlite:///{tmp_path_factory.mktemp('inference') / 'test.db'}")
    Base.metadata.create_all(engine)

    def get_test_db():
        with Session(engine) as session:
            yield session

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setitem(app.dependency_overrides, get_db, get_test_db)
        with TestClient(app) as test_client:
            yield test_client
    engine.dispose()


def test_home(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["project"] == "CyberAgent AI"
    assert "backend is running" in data["message"]


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True


def test_model_info(client):
    response = client.get("/api/v1/model-info")
    assert response.status_code == 200
    data = response.json()
    assert "model" in data
    assert "feature_count" in data
    assert "required_features" in data
    assert data["feature_count"] > 0


def test_predict_endpoint(client):
    info_resp = client.get("/api/v1/model-info")
    required_features = info_resp.json()["required_features"]

    # Supply dummy zeroes for all required features
    sample_features = {feat: 0.0 for feat in required_features}

    response = client.post(
        "/api/v1/predict",
        json={"features": sample_features},
    )
    assert response.status_code == 200
    result = response.json()
    assert "prediction" in result
    assert "label" in result
    assert result["label"] in ["Benign", "Attack"]
    manual = client.post("/api/v1/predict/manual", json={"features": sample_features})
    assert manual.status_code == 200
    for key in ("prediction", "label", "attack_score", "threshold", "model"):
        assert result[key] == manual.json()[key]

    sample_features[required_features[0]] = None
    assert client.post("/api/v1/predict", json={"features": sample_features}).status_code == 200
    assert client.post("/api/v1/predict/manual", json={"features": sample_features}).status_code == 422
    sample_features[required_features[0]] = 1e100
    for path in ("predict", "predict/manual"):
        assert client.post(f"/api/v1/{path}", json={"features": sample_features}).status_code == 422


def test_inference_accepts_large_finite_integer():
    predictor = CyberattackPredictor()
    values = dict.fromkeys(predictor.features, 0)
    values[predictor.features[0]] = 10**30
    assert predictor.predict(values) == predictor.predict(
        {key: float(value) for key, value in values.items()}
    )
    values[predictor.features[0]] = 10**400
    with pytest.raises(ValueError, match="must be finite"):
        predictor.predict(values)


def test_batch_and_single_match_on_deployed_model():
    predictor = CyberattackPredictor()
    assert len(predictor.features) == 78
    rows = [
        dict.fromkeys(predictor.features, None),
        dict.fromkeys(predictor.features, 0.0),
        dict(predictor.medians),
    ]
    assert predictor.predict_many(rows) == [predictor.predict(row) for row in rows]
