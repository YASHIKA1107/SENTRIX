"""
Sentrix ML - Predictor

Loads the model saved by ml/train.py and scores email text. The model is
loaded once and reused; it is NEVER trained here.

The ML score (0-100) is the model's estimated phishing-class probability
times 100. It is an indicative signal from a model trained on a small
demonstration dataset - NOT a guarantee and NOT a real-world probability.

If the model files are missing or cannot be loaded, predict_* functions do
not raise: they return model_status "unavailable" so the rule engine can
carry on alone.

Environment variable SENTRIX_ML_MODEL_DIR can point to a different model
folder (used for testing the "model missing" case).
"""

import os
from pathlib import Path

from ml.features import build_text

MODEL_NAME = "tfidf_logistic_regression"
PHISHING_LABEL = "phishing"
LEGITIMATE_LABEL = "legitimate"

_ROOT = Path(__file__).resolve().parent.parent
_cache = None  # (vectorizer, model, phishing_column) once loaded successfully


def _model_dir() -> Path:
    override = os.environ.get("SENTRIX_ML_MODEL_DIR")
    return Path(override) if override else _ROOT / "ml" / "model"


def _load():
    """Load and cache the model. Raises if it cannot be loaded."""
    global _cache
    if _cache is None:
        import joblib  # imported here so a missing library = "unavailable", not a crash

        folder = _model_dir()
        vectorizer = joblib.load(folder / "vectorizer.joblib")
        model = joblib.load(folder / "phishing_model.joblib")
        phishing_column = list(model.classes_).index(PHISHING_LABEL)
        _cache = (vectorizer, model, phishing_column)
    return _cache


def _unavailable() -> dict:
    return {"classification": None, "ml_score": None, "model_status": "unavailable"}


def predict_text(text: str) -> dict:
    """Score already-built feature text. Never raises."""
    try:
        vectorizer, model, phishing_column = _load()
        probability = float(model.predict_proba(vectorizer.transform([text]))[0][phishing_column])
        score = max(0, min(100, int(probability * 100 + 0.5)))  # round half up, 0-100
        return {
            "classification": PHISHING_LABEL if probability >= 0.5 else LEGITIMATE_LABEL,
            "ml_score": score,
            "model_status": "available",
        }
    except Exception:
        return _unavailable()


def predict_email(subject, sender, body) -> dict:
    """Build the feature text (same function training used), then score it."""
    return predict_text(build_text(subject, sender, body))
