"""Training reference construction and feature distribution comparisons."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from pydantic import AwareDatetime, BaseModel, Field, FiniteFloat

TRAINING_PATH = Path("data/processed/train.csv")
REFERENCE_PATH = Path("models/drift_reference.json")
KS_REFERENCE_LIMIT = 4096


class ModelIdentity(BaseModel):
    name: str
    version: str | None
    artifact_sha256: str
    features: list[str]


class FeatureReference(BaseModel):
    minimum: FiniteFloat
    maximum: FiniteFloat
    quantiles: list[FiniteFloat]
    edges: list[FiniteFloat]
    counts: list[int]
    sample: list[FiniteFloat]


class TrainingReference(BaseModel):
    format_version: int = Field(default=1, ge=1, le=1)
    model: ModelIdentity
    source: str
    training_sha256: str
    created_at: AwareDatetime
    sample_count: int = Field(gt=0)
    features: dict[str, FeatureReference]


def model_identity(predictor) -> ModelIdentity:
    return ModelIdentity(
        name=predictor.model_name,
        version=predictor.model_version,
        artifact_sha256=predictor.artifact_sha256,
        features=list(predictor.features),
    )


def histogram(values: np.ndarray, minimum: float, maximum: float, edges: list[float]):
    finite = values[np.isfinite(values)]
    interior = finite[(finite >= minimum) & (finite <= maximum)]
    counts = np.bincount(
        np.searchsorted(edges, interior, side="right"), minlength=len(edges) + 1
    )
    return [
        int(np.count_nonzero(finite < minimum)),
        *counts.tolist(),
        int(np.count_nonzero(finite > maximum)),
        int(values.size - finite.size),
    ]


def build_training_reference(root: Path, model: ModelIdentity) -> TrainingReference:
    path = root / TRAINING_PATH
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        stream.seek(0)
        frame = pd.read_csv(stream, usecols=model.features)[model.features]
    if frame.empty:
        raise ValueError("Training partition is empty")
    rng = np.random.default_rng(0)
    references = {}
    for name in model.features:
        values = pd.to_numeric(frame[name], errors="coerce").to_numpy(dtype=float)
        finite = values[np.isfinite(values)]
        if not finite.size:
            raise ValueError(f"No finite training values for {name}")
        quantiles = np.quantile(
            finite, np.linspace(0, 1, 11), method="nearest"
        ).tolist()
        minimum, maximum = quantiles[0], quantiles[-1]
        edges = sorted({value for value in quantiles if minimum < value < maximum})
        sample = rng.choice(finite, min(finite.size, KS_REFERENCE_LIMIT), replace=False)
        references[name] = FeatureReference(
            minimum=minimum,
            maximum=maximum,
            quantiles=quantiles,
            edges=edges,
            counts=histogram(values, minimum, maximum, edges),
            sample=sorted(sample.tolist()),
        )
    return TrainingReference(
        model=model,
        source=str(TRAINING_PATH),
        training_sha256=digest,
        created_at=datetime.now(timezone.utc),
        sample_count=len(frame),
        features=references,
    )


class FeatureResult(BaseModel):
    feature_name: str
    reference_sample_count: int
    current_sample_count: int
    reference_missing_count: int
    current_missing_count: int
    psi_score: float | None = None
    ks_statistic: float | None = None
    ks_p_value: float | None = None
    adjusted_p_value: float | None = None
    status: str = "insufficient_data"
    warnings: list[str] = Field(default_factory=list)


def population_stability(reference: list[int], current: list[int]) -> float:
    # Half-count smoothing keeps empty categories finite without discarding them.
    p = np.asarray(reference, dtype=float) + 0.5
    q = np.asarray(current, dtype=float) + 0.5
    p /= p.sum()
    q /= q.sum()
    return float(np.sum((q - p) * np.log(q / p)))


def assess(
    reference, rows, *, minimum_samples, psi_threshold, alpha, minimum_ks_effect
):
    from scipy.stats import ks_2samp

    results = []
    for index, name in enumerate(reference.model.features):
        baseline = reference.features[name]
        values = np.asarray([row[index] for row in rows], dtype=float)
        counts = histogram(values, baseline.minimum, baseline.maximum, baseline.edges)
        finite = values[np.isfinite(values)]
        result = FeatureResult(
            feature_name=name,
            reference_sample_count=reference.sample_count,
            current_sample_count=len(rows),
            reference_missing_count=baseline.counts[-1],
            current_missing_count=counts[-1],
        )
        results.append(result)
        if min(len(rows), reference.sample_count) < minimum_samples:
            result.warnings.append("Too few observations for comparison.")
            continue

        result.status = "stable"
        result.psi_score = population_stability(baseline.counts, counts)
        if result.psi_score >= psi_threshold:
            result.status = "drifted"
            result.warnings.append("PSI crossed the configured distribution threshold.")
        combined = np.concatenate((baseline.sample, finite))
        if min(len(baseline.sample), finite.size) < minimum_samples:
            result.warnings.append(
                "KS skipped because too few finite observations were available."
            )
        elif np.unique(combined).size != combined.size:
            result.warnings.append(
                "KS skipped because ties violate the continuous test assumption."
            )
        else:
            test = ks_2samp(
                baseline.sample, finite, alternative="two-sided", method="asymp"
            )
            result.ks_statistic = float(test.statistic)
            result.ks_p_value = float(test.pvalue)

    # Holm correction controls family-wise error without independence assumptions.
    tested = sorted(
        (result for result in results if result.ks_p_value is not None),
        key=lambda result: result.ks_p_value,
    )
    adjusted = 0.0
    for rank, result in enumerate(tested):
        adjusted = max(adjusted, min(1.0, result.ks_p_value * (len(tested) - rank)))
        result.adjusted_p_value = adjusted
        if adjusted <= alpha and result.ks_statistic >= minimum_ks_effect:
            result.status = "drifted"
            result.warnings.append(
                "KS passed the Holm-adjusted significance and effect thresholds."
            )
    return results


def reference_digest(reference: TrainingReference) -> str:
    data = json.dumps(
        reference.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(data.encode()).hexdigest()
