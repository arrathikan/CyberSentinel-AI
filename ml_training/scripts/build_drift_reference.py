"""Build the selected model's reference from the processed training partition."""

from backend.app.ml.drift import (
    REFERENCE_PATH,
    build_training_reference,
    model_identity,
)
from backend.app.ml.inference import ROOT, CyberattackPredictor


def main():
    reference = build_training_reference(ROOT, model_identity(CyberattackPredictor()))
    path = ROOT / REFERENCE_PATH
    temporary = path.with_suffix(".tmp")
    temporary.write_text(reference.model_dump_json(), encoding="utf-8")
    temporary.replace(path)
    print(
        f"Saved {len(reference.model.features)} feature distributions from "
        f"{reference.sample_count} training rows to {path}"
    )


if __name__ == "__main__":
    main()
