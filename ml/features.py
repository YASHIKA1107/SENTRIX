"""
Sentrix ML - Feature text

ONE function turns an email's parts into the single text string the model
reads. It is used by BOTH training (train.py) and prediction (predictor.py)
so the model always sees text built the same way. Never build the text
anywhere else.
"""

# Very long bodies add cost but little signal; keep only the start.
MAX_CHARS = 20000


def build_text(subject, sender, body) -> str:
    """Combine subject, sender and body into one string for the vectorizer."""
    parts = [
        f"subject {subject or ''}",
        f"sender {sender or ''}",
        str(body or ""),
    ]
    return " ".join(parts)[:MAX_CHARS]
