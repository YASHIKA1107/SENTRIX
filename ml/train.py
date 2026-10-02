"""
Sentrix ML - Training script

Run once (not on every API request):

    python ml/train.py

Steps: load the demonstration dataset -> split train/test -> train
TF-IDF + Logistic Regression -> print evaluation -> save the vectorizer and
model into ml/model/ -> exit.

IMPORTANT: the dataset is a SMALL hand-written DEMONSTRATION set. The
numbers printed here come from a tiny test split and must NOT be read as
real-world accuracy. See ml/README.md.
"""

import sys
from pathlib import Path

# Make "import ml...." work no matter where this script is launched from.
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline

from ml.dataset import DATASET_NOTE, PHISHING, load_dataset

RANDOM_STATE = 42
TEST_SIZE = 0.25
MODEL_DIR = ROOT / "ml" / "model"


def make_vectorizer():
    return TfidfVectorizer(lowercase=True, ngram_range=(1, 2), sublinear_tf=True)


def make_classifier():
    # class_weight="balanced" keeps the two classes equally important.
    return LogisticRegression(C=5.0, class_weight="balanced", max_iter=1000, random_state=RANDOM_STATE)


def main():
    texts, labels = load_dataset()
    print("=" * 60)
    print("SENTRIX ML training")
    print(DATASET_NOTE)
    print("=" * 60)
    print(f"Dataset size : {len(texts)} emails "
          f"({labels.count('phishing')} phishing, {labels.count('legitimate')} legitimate)")

    x_train, x_test, y_train, y_test = train_test_split(
        texts, labels, test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=labels
    )
    print(f"Split        : {len(x_train)} train / {len(x_test)} test "
          f"(test_size={TEST_SIZE}, random_state={RANDOM_STATE}, stratified)")

    # --- Evaluation: train on the training split only, test on held-out data ---
    vectorizer = make_vectorizer()
    model = make_classifier()
    model.fit(vectorizer.fit_transform(x_train), y_train)
    predictions = model.predict(vectorizer.transform(x_test))

    print("\nHeld-out test results (tiny test set - indicative only):")
    print(f"  Accuracy  : {accuracy_score(y_test, predictions):.2f}")
    print(f"  Precision : {precision_score(y_test, predictions, pos_label=PHISHING):.2f}  (phishing class)")
    print(f"  Recall    : {recall_score(y_test, predictions, pos_label=PHISHING):.2f}  (phishing class)")
    print(f"  F1-score  : {f1_score(y_test, predictions, pos_label=PHISHING):.2f}  (phishing class)")
    matrix = confusion_matrix(y_test, predictions, labels=["legitimate", "phishing"])
    print("  Confusion matrix (rows = actual, columns = predicted):")
    print("                 legitimate  phishing")
    print(f"    legitimate   {matrix[0][0]:>10}  {matrix[0][1]:>8}")
    print(f"    phishing     {matrix[1][0]:>10}  {matrix[1][1]:>8}")

    # 5-fold cross-validation gives a steadier (but still small-data) estimate.
    pipeline = make_pipeline(make_vectorizer(), make_classifier())
    folds = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    scores = cross_val_score(pipeline, texts, labels, cv=folds, scoring="f1_macro")
    print(f"\n5-fold cross-validation macro-F1: mean {scores.mean():.2f} "
          f"(min {scores.min():.2f}, max {scores.max():.2f})")

    print("\nCAUTION: a high score here only shows the model can separate THIS small,")
    print("hand-written dataset. It says little about real-world phishing.")

    # --- Final model: refit on ALL data, then save ---
    vectorizer = make_vectorizer()
    model = make_classifier()
    model.fit(vectorizer.fit_transform(texts), labels)

    names = vectorizer.get_feature_names_out()
    phishing_index = list(model.classes_).index(PHISHING)
    weights = model.coef_[0] if phishing_index == 1 else -model.coef_[0]
    order = weights.argsort()
    print("\nTerms pushing the score towards PHISHING :", ", ".join(names[i] for i in order[::-1][:8]))
    print("Terms pushing the score towards LEGITIMATE:", ", ".join(names[i] for i in order[:8]))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(vectorizer, MODEL_DIR / "vectorizer.joblib")
    joblib.dump(model, MODEL_DIR / "phishing_model.joblib")
    print(f"\nSaved final model (trained on all {len(texts)} examples) to:")
    print(f"  {MODEL_DIR / 'vectorizer.joblib'}")
    print(f"  {MODEL_DIR / 'phishing_model.joblib'}")
    print("Training finished.")


if __name__ == "__main__":
    main()
