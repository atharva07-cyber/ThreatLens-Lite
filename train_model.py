"""
train_model.py
---------------
Trains a Gradient Boosting classifier on data/urls.csv (url, label)
using the lexical features in scanner/url_features.py, and saves the
trained model + metrics to model/.

Run:
    python data/generate_sample_dataset.py   # first time only
    python train_model.py
"""

import csv
import json
import os

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from scanner.url_features import feature_names, features_as_vector

DATA_PATH = "data/urls.csv"
MODEL_PATH = "model/phishing_model.joblib"
METRICS_PATH = "model/metrics.json"


def load_dataset(path):
    urls, labels = [], []
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            urls.append(row["url"])
            labels.append(int(row["label"]))
    return urls, labels


def main():
    if not os.path.exists(DATA_PATH):
        raise SystemExit(
            f"{DATA_PATH} not found. Run "
            "`python data/generate_sample_dataset.py` first, "
            "or drop in the Kaggle CSV as data/urls.csv."
        )

    urls, labels = load_dataset(DATA_PATH)
    X = np.array([features_as_vector(u) for u in urls])
    y = np.array(labels)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = GradientBoostingClassifier(random_state=42)
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    y_proba = clf.predict_proba(X_test)[:, 1]

    metrics = {
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred), 4),
        "recall": round(recall_score(y_test, y_pred), 4),
        "f1_score": round(f1_score(y_test, y_pred), 4),
        "roc_auc": round(roc_auc_score(y_test, y_proba), 4),
        "n_train": len(X_train),
        "n_test": len(X_test),
        "features": feature_names,
    }

    os.makedirs("model", exist_ok=True)
    joblib.dump(clf, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)

    print("Training complete.")
    for k, v in metrics.items():
        if k != "features":
            print(f"  {k}: {v}")
    print(f"\nModel saved to {MODEL_PATH}")
    print(f"Metrics saved to {METRICS_PATH}")


if __name__ == "__main__":
    main()
