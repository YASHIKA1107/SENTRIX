# Sentrix - ML Module (Structure Only)

This folder will eventually hold the machine learning pipeline that
classifies emails as phishing vs legitimate.

**Current status: empty structure only. No model has been trained or
created.** A placeholder/fake model is deliberately avoided here so that
the detection pipeline never silently presents fabricated results as if
they came from a real trained classifier.

Planned layout (to be filled in during a later stage):

- `data/` - will hold the training datasets (e.g. Enron Email Dataset,
  Nazario Phishing Corpus, or a Kaggle phishing dataset). Not yet added.
- `notebooks/` - will hold exploratory data analysis / experimentation
  notebooks used while building the classifier. Not yet added.
- `train_model.py` (future file) - the actual training script, added once
  a real dataset is in place.
- `phishing_model.pkl` (future file) - the saved trained model, produced
  by `train_model.py`, consumed by the backend's detection module.

Nothing in this folder is wired into the backend yet.
