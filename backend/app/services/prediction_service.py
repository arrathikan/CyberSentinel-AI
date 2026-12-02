"""Persist model outputs with the shared alert and incident policies."""

from sqlalchemy.orm import Session

from backend.app.api.correlation import correlate_alert
from backend.app.database.models import Prediction, SecurityAlert


def persist_predictions(
    db: Session, model_version, results, metadata, severity_policy, correlation_policy
):
    records = []
    for output in results:
        prediction = Prediction(
            model_name=output["model"],
            model_version=model_version,
            prediction=output["prediction"],
            attack_score=output["attack_score"],
            threshold=output["threshold"],
        )
        alert = None
        if prediction.prediction == 1:
            alert = SecurityAlert(
                prediction=prediction,
                severity=severity_policy.classify(prediction.attack_score),
            )
            db.add(alert)
        db.add(prediction)
        records.append((prediction, alert))

    db.flush()
    saved = []
    for output, (prediction, alert), flow in zip(
        results, records, metadata, strict=True
    ):
        if alert is not None:
            correlate_alert(db, alert, flow, correlation_policy)
        saved.append(
            {
                **output,
                "prediction_id": prediction.id,
                "alert_id": alert.id if alert else None,
            }
        )
    return saved
