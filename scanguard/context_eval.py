import json
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix, roc_auc_score, average_precision_score

from .config import DATA_SAMPLE, REPORTS, METRICS_PATH
from .predict import predict_text


def evaluate_context_regression():
    path = DATA_SAMPLE / "banking_hard_negatives.csv"
    if not path.exists():
        raise FileNotFoundError(path)
    df = pd.read_csv(path)
    y_true = df["label"].astype(int).to_numpy()
    y_probability = []
    y_pred = []
    rows = []
    threshold = 0.5
    if METRICS_PATH.exists():
        threshold = float(json.loads(METRICS_PATH.read_text()).get("optimized_threshold", 0.5))
    for text, label in zip(df["text"].astype(str), y_true):
        result = predict_text(text)
        probability = float(result["scam_probability"] / 100.0)
        predicted = 1 if probability >= threshold else 0
        y_probability.append(probability)
        y_pred.append(predicted)
        rows.append({
            "text": text,
            "expected_label": int(label),
            "predicted_label": predicted,
            "probability": round(probability, 6),
            "safe_context_score": result["context_analysis"]["safe_context_score"],
            "malicious_context_score": result["context_analysis"]["malicious_context_score"],
            "suspicious_phrases": result["suspicious_phrases"],
        })

    report = {
        "dataset": str(path),
        "optimized_threshold": threshold,
        "samples": int(len(df)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_probability)) if len(set(y_true.tolist())) > 1 else None,
        "pr_auc": float(average_precision_score(y_true, y_probability)) if len(set(y_true.tolist())) > 1 else None,
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist(),
        "rows": rows,
    }
    (REPORTS / "context_regression.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    evaluate_context_regression()
