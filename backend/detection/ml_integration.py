"""
Sentrix Detection - ML integration layer (Stage 9)

The ONLY place where the backend talks to the ML package in ../ml/.
It turns a parsed email into the ML result block that engine.py adds to
the /analyze response.

Safety: this module never raises. If scikit-learn is not installed, the
model files are missing, or anything else goes wrong, it returns
{"available": False, ...} and the rule engine carries on alone.
"""

import re
import sys
from email import message_from_string
from pathlib import Path

# The ml/ folder sits next to backend/ (SENTRIX/ml). Add the project root to
# Python's import path using this file's location - NOT the current folder -
# so it works wherever Flask is started from.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

ML_MODEL_NAME = "tfidf_logistic_regression"

# ML is only applied when subject + body contain at least this many words.
ML_MIN_WORDS = 5
_WORD_PATTERN = re.compile(r"[A-Za-z0-9']+")


def unavailable_ml() -> dict:
    return {
        "available": False,
        "classification": None,
        "score": None,
        "model": ML_MODEL_NAME,
    }


def _extract_body(raw_email: str) -> str:
    """
    Plain-text body of the email, using only Python's standard library.
    Prefers text/plain parts; falls back to any text part. Returns "" if
    nothing usable is found. Never raises.
    """
    try:
        message = message_from_string(raw_email)
        parts = list(message.walk()) if message.is_multipart() else [message]
        texts = []
        for part in parts:
            if part.is_multipart() or part.get_content_maintype() != "text":
                continue
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            texts.append((part.get_content_subtype() == "plain", payload.decode(charset, errors="replace")))
        plain = [text for is_plain, text in texts if is_plain]
        return "\n".join(plain if plain else [text for _, text in texts])
    except Exception:
        return ""


def get_ml_assessment(parsed: dict, raw_email: str) -> dict:
    """
    Returns {"available", "classification", "score", "model"}.
    Subject and sender come from the existing parser's output; the body is
    read separately so this layer does not depend on parser internals.
    """
    try:
        from ml.predictor import predict_email  # imported here: failures stay local

        subject = parsed.get("subject", "")
        sender = parsed.get("sender_raw", "")
        body = _extract_body(raw_email)

        # Too little text (e.g. malformed or near-empty input): a text model
        # has nothing meaningful to judge and just returns its neutral
        # baseline (~50). Skip ML so the rule-based result stands unchanged.
        if len(_WORD_PATTERN.findall(f"{subject} {body}")) < ML_MIN_WORDS:
            return unavailable_ml()

        result = predict_email(subject, sender, body)
        if result.get("model_status") != "available":
            return unavailable_ml()
        return {
            "available": True,
            "classification": result["classification"],
            "score": result["ml_score"],
            "model": ML_MODEL_NAME,
        }
    except Exception:
        return unavailable_ml()
