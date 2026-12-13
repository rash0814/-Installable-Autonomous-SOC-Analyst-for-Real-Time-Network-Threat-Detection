
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = PROJECT_ROOT / "ml_artifacts"


class MLDetector:
    """Random Forest binary network-flow classifier."""

    def __init__(self):
        metadata_path = ARTIFACT_DIR / "model_metadata.json"
        model_path = ARTIFACT_DIR / "random_forest.joblib"

        with open(metadata_path, "r", encoding="utf-8") as file:
            self.metadata = json.load(file)

        self.feature_names = self.metadata["selected_features"]
        self.threshold = float(
            self.metadata["provisional_rf_threshold"]
        )

        self.model = joblib.load(model_path)

        if len(self.feature_names) != self.model.n_features_in_:
            raise ValueError("ML model feature count mismatch")

        print(
            "[ML MODEL LOADED] Random Forest | "
            f"Features={len(self.feature_names)} | "
            f"Threshold={self.threshold}"
        )

    def predict(self, features):
        values = np.asarray(features, dtype=np.float32).reshape(-1)

        if len(values) != len(self.feature_names):
            raise ValueError("Invalid number of ML features")

        if not np.all(np.isfinite(values)):
            raise ValueError("ML features contain NaN or infinity")

        # Preserve training feature names and order.
        # Match the NumPy input format used during training.
        model_input = values.reshape(1, -1)

        probabilities = self.model.predict_proba(model_input)[0]

        classes = list(self.model.classes_)
        attack_index = classes.index(1)

        attack_probability = float(
            probabilities[attack_index]
        )

        is_attack = attack_probability >= self.threshold

        return {
            "label": "ATTACK" if is_attack else "BENIGN",
            "attack_probability": round(
                attack_probability, 4
            ),
            "threshold": self.threshold,
            "model": "Random Forest"
        }
