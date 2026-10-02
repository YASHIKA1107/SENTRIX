# SENTRIX - ML Threat Detection (Stage 9)

This folder holds the small machine-learning part of SENTRIX. It **adds to** the
rule-based engine; it does not replace it.

> **This is a college minor project, not a production anti-phishing system.**

## What it does

A lightweight scikit-learn pipeline reads an email's text (subject + sender + body)
and estimates how phishing-like it is:

- **Vectorizer:** `TfidfVectorizer` (word 1-2 grams, lowercase, sublinear TF)
- **Classifier:** `LogisticRegression` (balanced class weights, fixed `random_state=42`)
- **Output:** a class (`phishing` / `legitimate`) and an **ML score 0-100**
  (the model's phishing-class probability x 100, rounded half up)

The ML score is an *indicative signal from a small demonstration model*. It is not
a guarantee, not a certainty, and not the real-world probability that an email is phishing.

## Files

| File | Purpose |
|---|---|
| `dataset.py` | The small hand-written DEMONSTRATION dataset |
| `features.py` | `build_text()` - turns subject/sender/body into model input (used by both training and prediction) |
| `train.py` | Trains and saves the model. Run once, **not** on every request |
| `predictor.py` | Loads the saved model and scores email text. Never crashes if the model is missing |
| `model/vectorizer.joblib`, `model/phishing_model.joblib` | Created by `train.py` |

The backend connects to this package through `backend/detection/ml_integration.py`.

## How to train

From the project root (`C:\Users\DELL\Desktop\SENTRIX`), with the backend virtual
environment active:

    python ml\train.py

It prints the dataset size, the train/test split, evaluation metrics, then saves the
two `.joblib` files into `ml\model\`. Training is deterministic (fixed random seed).
Re-run it whenever you change `dataset.py`. Restart Flask afterwards.

## How the hybrid score works (in `backend/detection/engine.py`)

    hybrid_score = round_half_up(0.6 x rule_score + 0.4 x ml_score), clamped to 0-100

- The rule score is the existing weighted sum of triggered rules (unchanged).
- If the ML model is unavailable, SENTRIX behaves **exactly** as before Stage 9:
  rule score only, `risk_score_type = "heuristic_rule_based"`.

Classification of the hybrid score:

| Condition | Classification |
|---|---|
| hybrid score >= 40 | `phishing` |
| hybrid score >= 1 **and** (a rule fired **or** ML score >= 50) | `suspicious` |
| otherwise | `no indicators found` |

The 40+ phishing threshold is the same as before. The last row is the one deliberate
change: the ML score is almost never exactly 0, so without it every clean email would
land in "suspicious". "No indicators found" keeps its meaning: no rule fired **and**
the model did not flag the email. It is still **not** a claim that the email is safe.

Results are deterministic: the same email and the same trained model always give the
same ML score, hybrid score and classification.

## When ML is skipped

ML is reported as `available: false` (and the rule result is used alone) when:

- the model files are missing or cannot be loaded, or scikit-learn is not installed;
- the email has fewer than 5 words of subject + body text (for example malformed
  input). A text model has nothing meaningful to judge there, and would just return
  its neutral baseline score.

Very short real emails therefore get a rule-only result.

## Limitations (please read)

- **Tiny, hand-written, demonstration dataset** (about 85 emails). It is NOT a
  production-quality phishing corpus and does not represent the variety of real phishing.
- The evaluation numbers printed by `train.py` come from a ~22-email test split and a
  5-fold cross-validation on the same tiny dataset. They only show the model can
  separate *this* data. They are **not** evidence of real-world accuracy.
- The model learns from word patterns, so it can learn quirks of the dataset. For example,
  legitimate examples often mention a fictional company ("acme"), so that word pushes a
  score towards "legitimate". The dataset was adjusted to remove the most obvious
  shortcuts (domain endings, `http` vs `https`), but others remain.
- It only reads text. It does not check links, attachments, images or sender reputation.
  Well-written phishing without typical trigger words can be missed, and ordinary
  emails that use security wording can be over-scored.
- Only English-style text is represented.
- The final saved model is trained on **all** examples (after evaluation on a held-out
  split), so there is no untouched test set for the saved model.
- It is not a substitute for a real security product, mail-server filtering or human judgement.

## Testing the "model missing" case

Set `SENTRIX_ML_MODEL_DIR` to a folder that does not exist before starting Flask:

    $env:SENTRIX_ML_MODEL_DIR = "C:\does-not-exist"

`/analyze` then returns the rule-based result with `ml.available = false`.
Remove it again with `Remove-Item Env:SENTRIX_ML_MODEL_DIR`.
