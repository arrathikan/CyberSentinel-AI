
"""
CyberAgent AI - Step 8
Load the selected model and predict network traffic.

Only locally trained, trusted model artifacts are loaded.
"""

import hashlib
import json
import logging
from math import isfinite
from pathlib import Path

import joblib
import pandas as pd


ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = ROOT / "models"
MAX_FEATURE_VALUE = 3.4028234663852886e38

ALLOWED_MODELS = {
    "models/random_forest_model.joblib",
    "models/xgboost_model.joblib",
}


class CyberattackPredictor:

    def __init__(self):
        selection_file = (
            MODEL_DIR / "selected_model.json"
        )

        selection = json.loads(
            selection_file.read_text(encoding="utf-8")
        )

        relative_path = selection["artifact_path"]

        # Never load a model path supplied by API clients.
        if relative_path not in ALLOWED_MODELS:
            raise ValueError("Unapproved model artifact")

        model_path = ROOT / relative_path

        # Joblib files must come from a trusted source.
        with model_path.open("rb") as stream:
            self.artifact_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            artifact = joblib.load(stream)

        self.model = artifact["model"]
        self.model_name = selection["selected_model"]
        version = selection.get("model_version", artifact.get("model_version"))
        if version is not None and (not isinstance(version, str) or not version.strip()):
            raise ValueError("Model version must be a nonempty string")
        self.model_version = version
        self.features = artifact["feature_columns"]
        self.medians = artifact["imputation_medians"]
        self.threshold = float(
            selection["decision_threshold"]
        )

        if len(self.features) != len(set(self.features)):
            raise ValueError("Duplicate feature names")

        if set(self.medians) != set(self.features):
            raise ValueError("Imputation metadata mismatch")

        if not 0 <= self.threshold <= 1:
            raise ValueError("Invalid decision threshold")

        if list(self.model.classes_) != [0, 1]:
            raise ValueError("Expected classes [0, 1]")

        if hasattr(self.model, "n_features_in_"):
            if self.model.n_features_in_ != len(self.features):
                raise ValueError("Model feature count mismatch")
        trained_names = getattr(self.model, "feature_names_in_", None)
        if trained_names is not None and list(trained_names) != self.features:
            raise ValueError("Model feature names or order mismatch")

        logging.getLogger(__name__).info("Loaded %s (%d features)", self.model_name, len(self.features))

    def _prepare(self, values: dict):
        """
        Predict one pre-extracted network flow.

        Expected:
        {feature_name: numeric_value_or_null}

        Missing feature keys and unexpected feature names
        are rejected. Null values use training medians.
        """

        expected = set(self.features)
        provided = set(values)

        missing = sorted(expected - provided)
        unexpected = provided - expected

        if missing or unexpected:
            raise ValueError(
                f"Missing features: {missing[:10]}; "
                f"Unexpected feature count: {len(unexpected)}"
            )

        cleaned = {}

        for feature in self.features:
            value = values[feature]

            if value is None:
                cleaned[feature] = float(
                    self.medians[feature]
                )
                continue

            # Reject strings, booleans and nonnumeric input.
            if isinstance(value, bool) or not isinstance(
                value, (int, float)
            ):
                raise ValueError(
                    f"{feature} must be numeric or null"
                )

            try:
                numeric_value = float(value)
            except OverflowError as exc:
                raise ValueError(f"{feature} must be finite") from exc

            if not isfinite(numeric_value):
                raise ValueError(
                    f"{feature} must be finite"
                )
            if abs(numeric_value) > MAX_FEATURE_VALUE:
                raise ValueError(f"{feature} exceeds the supported numeric range")

            cleaned[feature] = numeric_value

        return cleaned

    def predict(self, values: dict):
        return self.predict_many([values])[0]

    def predict_many(self, rows: list[dict]):
        if not rows:
            return []
        frame = pd.DataFrame([self._prepare(values) for values in rows], columns=self.features)
        scores = self.model.predict_proba(frame)[:, 1]
        results = []
        for value in scores:
            score = float(value)
            prediction = int(score >= self.threshold)
            results.append({
                "model": self.model_name,
                "prediction": prediction,
                "label": "Attack" if prediction else "Benign",
                "attack_score": round(score, 6),
                "threshold": self.threshold,
            })
        return results
