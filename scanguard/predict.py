import os
import joblib
import json
from .config import MODEL_PATH, METRICS_PATH, REPORTS
from .features import extract_features, suspicious_phrases, contextual_analysis
from .intelligence import analyze_urls, detect_unicode_obfuscation, hinglish_analysis


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError("Model not trained yet. Run python train.py first.")
    return joblib.load(MODEL_PATH)


def predict_text(text, model=None):
    model = model or load_model()
    text = str(text or "")
    probability = float(model.predict_proba([text])[0][1])

    bigru_probability = None
    if os.getenv("ENABLE_BIGRU", "false").lower() in {"1", "true", "yes"}:
        try:
            from .bigru import predict_bigru
            bigru_probability = float(predict_bigru(text)["scam_probability"])
            bigru_probability /= 100.0
        except Exception:
            bigru_probability = None

    if bigru_probability is not None:
        lr_f1 = 0.0
        bigru_f1 = 0.0
        try:
            if METRICS_PATH.exists():
                lr_f1 = float(json.loads(METRICS_PATH.read_text()).get("overall", {}).get("f1_score", 0.0))
            bigru_path = REPORTS / "bigru_metrics.json"
            if bigru_path.exists():
                bigru_f1 = float(json.loads(bigru_path.read_text()).get("f1_score", 0.0))
        except Exception:
            lr_f1 = bigru_f1 = 0.0
        total = lr_f1 + bigru_f1
        lr_weight = lr_f1 / total if total else 0.5
        bigru_weight = bigru_f1 / total if total else 0.5
        probability = lr_weight * probability + bigru_weight * bigru_probability

    normalized_text, unicode_obfuscation = detect_unicode_obfuscation(text)
    hinglish = hinglish_analysis(normalized_text)
    url_intelligence = analyze_urls(normalized_text)
    context = contextual_analysis(normalized_text)

    language_obfuscation_risk = 0
    language_obfuscation_risk += 12 if hinglish["likely_hinglish"] else 0
    language_obfuscation_risk += min(20, len(unicode_obfuscation) * 5)

    decision_threshold = 0.5
    try:
        if os.getenv("DECISION_THRESHOLD"):
            decision_threshold = float(os.getenv("DECISION_THRESHOLD"))
        elif METRICS_PATH.exists():
            decision_threshold = float(json.loads(METRICS_PATH.read_text()).get("optimized_threshold", 0.5))
    except Exception:
        decision_threshold = 0.5

    combined_probability = min(1.0, probability + 0.20 * (url_intelligence["overall_risk"] / 100.0) + 0.10 * (language_obfuscation_risk / 100.0))

    safe_score = context["safe_context_score"]
    malicious_score = context["malicious_context_score"]
    context_multiplier = 1.0
    if safe_score >= 40 and malicious_score == 0:
        context_multiplier = max(0.25, 1.0 - (safe_score / 100.0 * 0.78))
        combined_probability *= context_multiplier

    label = "SCAM / PHISHING" if combined_probability >= decision_threshold else "LIKELY SAFE"
    risk = "High" if combined_probability >= 0.75 else "Medium" if combined_probability >= 0.40 else "Low"

    return {
        "label": label,
        "scam_probability": round(combined_probability * 100, 2),
        "safe_probability": round((1 - combined_probability) * 100, 2),
        "model_probability": round(probability * 100, 2),
        "risk_level": risk,
        "features": extract_features(normalized_text),
        "suspicious_phrases": suspicious_phrases(normalized_text),
        "unicode_analysis": unicode_obfuscation,
        "hinglish_analysis": hinglish,
        "url_intelligence": url_intelligence,
        "context_analysis": context,
        "ensemble": {
            "model": "calibrated-tfidf-logistic" + ("+bigru" if bigru_probability is not None else ""),
            "tfidf_probability": round(float(model.predict_proba([text])[0][1]) * 100, 2),
            "bigru_probability": None if bigru_probability is None else round(bigru_probability * 100, 2),
            "url_risk": url_intelligence["overall_risk"],
            "language_obfuscation_risk": language_obfuscation_risk,
            "safe_context_score": safe_score,
            "malicious_context_score": malicious_score,
            "context_multiplier": round(context_multiplier, 4),
        },
        "model_version": os.getenv("MODEL_VERSION", "tfidf-logistic-calibrated-v1"),
        "note": "Model estimate only. Never treat this score as proof; verify through official channels.",
    }
