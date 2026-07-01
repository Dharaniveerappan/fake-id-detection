"""
Trust Score Engine
==================

Uses an Isolation Forest anomaly-detection model to convert raw user
behavioral features (device, location, login time, failed attempts, etc.)
into a Trust Score between 0 and 100.

Decision policy (matches project spec):
    trust_score < 30        -> BLOCKED
    30 <= trust_score < 60  -> MFA_REQUIRED
    trust_score >= 60       -> FULL_ACCESS
"""

import os
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "isolation_forest.joblib")

FEATURE_COLUMNS = [
    "login_hour",
    "failed_attempts",
    "is_new_device",
    "is_new_location",
]


def _to_feature_vector(attempt: dict) -> pd.DataFrame:
    row = {
        "login_hour": attempt["login_hour"],
        "failed_attempts": attempt["failed_attempts"],
        "is_new_device": int(attempt["is_new_device"]),
        "is_new_location": int(attempt["is_new_location"]),
    }
    return pd.DataFrame([row], columns=FEATURE_COLUMNS)


class TrustEngine:
    def __init__(self):
        self.model: IsolationForest | None = None
        # Calibration bounds for mapping raw anomaly scores -> 0-100 trust,
        # derived from the training distribution itself (see _calibrate()).
        self.score_low: float = -0.65
        self.score_high: float = -0.30
        self._load_or_train()

    def _load_or_train(self):
        if os.path.exists(MODEL_PATH):
            self.model = joblib.load(MODEL_PATH)
            self._calibrate(self._synthetic_normal_data())
        else:
            normal = self._synthetic_normal_data()
            self.model = self._fit(normal)
            self._calibrate(normal)
            os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
            joblib.dump(self.model, MODEL_PATH)

    @staticmethod
    def _synthetic_normal_data() -> pd.DataFrame:
        """
        Bootstraps synthetic 'normal' behaviour so the API works immediately.
        Replace with real collected behavioral logs and call retrain() for
        production use.
        """
        rng = np.random.default_rng(42)
        n = 500
        return pd.DataFrame({
            "login_hour": rng.integers(7, 20, n),          # normal working hours
            "failed_attempts": rng.integers(0, 2, n),       # rarely fail
            "is_new_device": rng.choice([0, 1], n, p=[0.9, 0.1]),
            "is_new_location": rng.choice([0, 1], n, p=[0.9, 0.1]),
        })

    @staticmethod
    def _fit(df: pd.DataFrame) -> IsolationForest:
        model = IsolationForest(n_estimators=200, contamination=0.1, random_state=42)
        model.fit(df[FEATURE_COLUMNS])
        return model

    def _calibrate(self, training_df: pd.DataFrame):
        """
        Sets score_low/score_high from the training data's own raw score
        distribution: the 1st percentile anchors trust close to 0 (edge of
        'normal'), the 90th percentile anchors trust=100 (typical normal
        behaviour). This keeps everyday logins comfortably in FULL_ACCESS
        territory while genuine outliers still score low.
        """
        raw_scores = self.model.score_samples(training_df[FEATURE_COLUMNS])
        self.score_low = float(np.percentile(raw_scores, 1))
        self.score_high = float(np.percentile(raw_scores, 90))

    def retrain(self, csv_path: str):
        """Retrain on real collected access logs (CSV with FEATURE_COLUMNS)."""
        df = pd.read_csv(csv_path)
        self.model = self._fit(df)
        self._calibrate(df)
        joblib.dump(self.model, MODEL_PATH)

    def score(self, attempt: dict) -> float:
        """
        Returns a trust score in [0, 100].
        IsolationForest.score_samples gives higher (less negative) values
        for 'normal' points and lower for anomalies. We rescale to 0-100
        using bounds calibrated from the training distribution.
        """
        X = _to_feature_vector(attempt)
        raw = self.model.score_samples(X)[0]

        trust = np.interp(raw, [self.score_low, self.score_high], [0, 100])
        trust = float(np.clip(trust, 0, 100))

        # Hard penalties for clearly risky signals (keeps behaviour explainable)
        if attempt["failed_attempts"] >= 5:
            trust = min(trust, 20)
        if attempt["is_new_device"] and attempt["is_new_location"]:
            trust = min(trust, 40)

        return round(trust, 2)

    @staticmethod
    def decide(trust_score: float) -> str:
        if trust_score < 30:
            return "BLOCKED"
        if trust_score < 60:
            return "MFA_REQUIRED"
        return "FULL_ACCESS"


# Singleton instance used by the FastAPI app
trust_engine = TrustEngine()
