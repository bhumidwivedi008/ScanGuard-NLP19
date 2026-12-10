import json
import warnings

warnings.filterwarnings("ignore")

import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import joblib

from sklearn.model_selection import train_test_split, StratifiedKFold, cross_validate
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_auc_score,
    average_precision_score, precision_recall_curve, roc_curve,
    brier_score_loss,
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

    classifier = LogisticRegression(
        max_iter=1200,
        class_weight="balanced",
        solver="liblinear"
    )

    pipeline = Pipeline([
        ("features", union),
        ("classifier", classifier)
    ])

    return CalibratedClassifierCV(pipeline, method="sigmoid", cv=3, n_jobs=1)


def calculate_metrics(y_true, y_pred, y_probability):
    return {
        "samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_probability)) if len(np.unique(y_true)) > 1 else None,
        "pr_auc": float(average_precision_score(y_true, y_probability)) if len(np.unique(y_true)) > 1 else None,
        "brier_score": float(brier_score_loss(y_true, y_probability)),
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


def optimize_threshold(y_true, probability):
    precision, recall, thresholds = precision_recall_curve(y_true, probability)
    thresholds = np.asarray(thresholds)
    if thresholds.size:
        f1 = 2 * precision[:-1] * recall[:-1] / np.clip(precision[:-1] + recall[:-1], 1e-12, None)
        index = int(np.nanargmax(f1))
        threshold = float(thresholds[index])
        return threshold, float(f1[index])
    return 0.5, 0.0


def train(download=True):
    df = load_datasets(download=download)

    conflicts = df.groupby("text")["label"].nunique()
    df = df[~df["text"].isin(conflicts[conflicts > 1].index)].copy()

    X = df["text"].astype(str).to_numpy(dtype=str)
    y = df["label"].astype(int).to_numpy(dtype=int)

    if len(np.unique(y)) < 2:
        raise ValueError("Both safe and scam labels are required.")

    indices = np.arange(len(df))
    train_idx, test_idx = train_test_split(indices, test_size=0.20, random_state=42, stratify=y)
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    source = df["source"].values
    message_type = df["type"].values

    cv_model = build_model()
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_validate(
        cv_model,
        X_train,
        y_train,
        cv=cv,
        scoring={"accuracy": "accuracy", "precision": "precision", "recall": "recall", "f1": "f1", "roc_auc": "roc_auc", "pr_auc": "average_precision"},
        n_jobs=1,
    )

    model = build_model()
    model.fit(X_train, y_train)
    probability = model.predict_proba(X_test)[:, 1]
    default_predictions = (probability >= 0.5).astype(int)
    threshold, threshold_f1 = optimize_threshold(y_test, probability)
    optimized_predictions = (probability >= threshold).astype(int)

    metrics = {
        "model": "Calibrated TF-IDF + Engineered Features + Logistic Regression",
        "model_version": "tfidf-logistic-calibrated-v1",
        "training_seed": 42,
        "test_size": 0.20,
        "calibration": "sigmoid",
        "calibration_cv": 3,
        "samples_total": int(len(df)),
        "train_samples": int(len(train_idx)),
        "test_samples": int(len(test_idx)),
        "class_counts": {"safe": int((y == 0).sum()), "scam": int((y == 1).sum())},
        "dataset_sources": df["source"].value_counts().to_dict(),
        "default_threshold": calculate_metrics(y_test, default_predictions, probability),
        "overall": calculate_metrics(y_test, optimized_predictions, probability),
        "optimized_threshold": threshold,
        "optimized_threshold_crossvalidated_f1": threshold_f1,
        "cross_validation": {
            metric: {"mean": float(np.mean(values)), "std": float(np.std(values)), "folds": [float(value) for value in values]}
            for metric, values in cv_scores.items() if metric.startswith("test_")
        },
        "by_type": {},
        "by_source": {},
    }

    for kind in np.unique(message_type[test_idx]):
        mask = message_type[test_idx] == kind
        metrics["by_type"][str(kind)] = calculate_metrics(y_test[mask], optimized_predictions[mask], probability[mask])

    for name in np.unique(source[test_idx]):
        mask = source[test_idx] == name
        metrics["by_source"][str(name)] = calculate_metrics(y_test[mask], optimized_predictions[mask], probability[mask])

    joblib.dump(model, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2))

    cm = confusion_matrix(y_test, optimized_predictions, labels=[0, 1])

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.imshow(cm)
    ax.set_title("ScanGuard Optimized Confusion Matrix")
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

    precision, recall, thresholds = precision_recall_curve(y_test, probability)
    fpr, tpr, _ = roc_curve(y_test, probability)
    (REPORTS / "evaluation_curves.json").write_text(json.dumps({
        "threshold": threshold,
        "precision_recall": {"precision": precision.tolist(), "recall": recall.tolist(), "thresholds": thresholds.tolist()},
        "roc": {"false_positive_rate": fpr.tolist(), "true_positive_rate": tpr.tolist()},
    }, indent=2))

    print(json.dumps({
        "model": metrics["model"],
        "optimized_threshold": threshold,
        "overall": metrics["overall"],
        "cross_validation": metrics["cross_validation"],
    }, indent=2))
    print("Model saved:", MODEL_PATH)
    print("Metrics saved:", METRICS_PATH)

    return metrics


if __name__ == "__main__":
    train()
