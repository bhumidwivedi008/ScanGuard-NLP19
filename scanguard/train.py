
import json
import warnings

warnings.filterwarnings("ignore")

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

from .config import MODEL_PATH, METRICS_PATH, REPORTS
from .datasets import load_datasets
from .features import extract_features, FeatureExtractor


def build_model():
    union = FeatureUnion([
        (
            "text_tfidf",
            TfidfVectorizer(
                max_features=45000,
                ngram_range=(1, 2),
                min_df=1,
                sublinear_tf=True,
                strip_accents="unicode"
            )
        ),
        (
            "numeric_features",
            Pipeline([
                ("extract", FeatureExtractor()),
                ("dict", DictVectorizer())
            ])
        )
    ])

    return Pipeline([
        ("features", union),
        (
            "classifier",
            LogisticRegression(
                max_iter=1200,
                class_weight="balanced",
                solver="liblinear"
            )
        )
    ])


def calculate_metrics(y_true, y_pred):
    return {
        "samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "confusion_matrix": confusion_matrix(
            y_true, y_pred, labels=[0, 1]
        ).tolist(),
        "classification_report": classification_report(
            y_true, y_pred,
            labels=[0, 1],
            target_names=["Safe", "Scam"],
            zero_division=0,
            output_dict=True
        )
    }


def train(download=True):
    df = load_datasets(download=download)

    conflicts = df.groupby("text")["label"].nunique()
    conflicts = conflicts[conflicts > 1].index
    df = df[~df["text"].isin(conflicts)].copy()

    X = df["text"].astype(str).values
    y = df["label"].astype(int).values

    if len(np.unique(y)) < 2:
        raise ValueError("Both safe and scam labels are required.")

    source = df["source"].values
    message_type = df["type"].values
    indices = np.arange(len(df))

    train_idx, test_idx = train_test_split(
        indices,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    X_train = X[train_idx]
    X_test = X[test_idx]
    y_train = y[train_idx]
    y_test = y[test_idx]

    model = build_model()
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)

    metrics = {
        "model": "TF-IDF + Engineered Features + Logistic Regression",
        "samples_total": int(len(df)),
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
        "class_counts": {
            "safe": int((y == 0).sum()),
            "scam": int((y == 1).sum())
        },
        "overall": calculate_metrics(y_test, predictions),
        "by_type": {},
        "by_source": {},
        "dataset_sources": df["source"].value_counts().to_dict()
    }

    for kind in np.unique(message_type[test_idx]):
        mask = message_type[test_idx] == kind
        metrics["by_type"][str(kind)] = calculate_metrics(
            y_test[mask], predictions[mask]
        )

    for name in np.unique(source[test_idx]):
        mask = source[test_idx] == name
        metrics["by_source"][str(name)] = calculate_metrics(
            y_test[mask], predictions[mask]
        )

    joblib.dump(model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2))

    cm = confusion_matrix(y_test, predictions, labels=[0, 1])

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cm)
    ax.set_title("ScanGuard Confusion Matrix")
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_xticks([0, 1], labels=["Safe", "Scam"])
    ax.set_yticks([0, 1], labels=["Safe", "Scam"])

    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center")

    fig.tight_layout()
    fig.savefig(REPORTS / "confusion_matrix.png", dpi=150)
    plt.close(fig)

    print("\nOVERALL METRICS:")
    print(json.dumps(metrics["overall"], indent=2))

    print("\nSMS / EMAIL METRICS:")
    print(json.dumps(metrics["by_type"], indent=2))

    print("\nSOURCE-WISE METRICS:")
    print(json.dumps(metrics["by_source"], indent=2))

    print("\nModel saved:", MODEL_PATH)
    print("Metrics saved:", METRICS_PATH)

    return metrics


if __name__ == "__main__":
    train()
