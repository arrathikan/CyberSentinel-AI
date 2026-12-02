"""Replay synthetic windows through a disposable local prediction API."""

from datetime import datetime, timezone

import httpx
import pandas as pd

from backend.app.ml.drift import TRAINING_PATH
from backend.app.ml.inference import ROOT


def main():
    with httpx.Client(base_url="http://127.0.0.1:8000", timeout=30) as client:
        features = (
            client.get("/api/v1/model-info")
            .raise_for_status()
            .json()["required_features"]
        )
        training = pd.read_csv(ROOT / TRAINING_PATH, usecols=features)[features]
        replay = training.sample(n=1500, replace=True, random_state=2026)
        for expected in ("stable", "drifted"):
            start = datetime.now(timezone.utc)
            for row in replay.itertuples(index=False, name=None):
                values = {
                    name: float(value) if pd.notna(value) else None
                    for name, value in zip(features, row, strict=True)
                }
                if expected == "drifted":
                    values["Destination Port"] = 65535
                client.post(
                    "/api/v1/predict", json={"features": values}
                ).raise_for_status()
            end = datetime.now(timezone.utc)
            data = (
                client.post(
                    "/api/v1/model/drift/analyze",
                    json={
                        "start": start.isoformat(),
                        "end": end.isoformat(),
                    },
                )
                .raise_for_status()
                .json()
            )
            report = data["report"]
            assert report["source"] == "synthetic"
            assert report["sample_count"] == len(replay)
            assert (
                client.get("/api/v1/model/drift").raise_for_status().json()["report"]
                == report
            )
            assert report["status"] == expected, data
            print(
                f"Synthetic {expected}: report={report['id']}, rows={report['sample_count']}, "
                f"drifted_features={report['drifted_feature_count']}"
            )
            if data["warning"]:
                feature = next(
                    item
                    for item in data["warning"]["features"]
                    if item["feature_name"] == "Destination Port"
                )
                print(f"Destination Port PSI={feature['psi_score']:.4f}")


if __name__ == "__main__":
    main()
