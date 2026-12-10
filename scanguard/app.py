from flask import Flask, render_template, request, jsonify, send_file
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import io
import csv
import json
import time
import os

from .predict import predict_text, load_model
from .explain import explain_text, explain_shap
from .storage import (
    save_scan, get_history, migrate_legacy_history, save_feedback,
    get_feedback, feedback_summary,
)
from .config import METRICS_PATH, REPORTS
from .monitoring import monitoring_summary, record_prediction, record_error

app = Flask(__name__, template_folder="../templates", static_folder="../static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("MAX_UPLOAD_BYTES", str(2 * 1024 * 1024)))

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[os.getenv("RATE_LIMIT_DEFAULT", "100 per minute")],
    storage_uri=os.getenv("RATE_LIMIT_STORAGE_URI", "memory://"),
)

migrate_legacy_history()


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
    return response


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/scan")
@limiter.limit(os.getenv("RATE_LIMIT_SCAN", "30 per minute"))
def scan():
    started = time.perf_counter()
    data = request.get_json(silent=True) or {}
    text = data.get("text", "")
    if not isinstance(text, str):
        record_error("invalid_input", "text was not a string")
        return jsonify({"error": "Text must be a string."}), 400
    text = text.strip()
    if len(text) < 4:
        record_error("invalid_input", "text was shorter than 4 characters")
        return jsonify({"error": "Please enter a message with at least 4 characters."}), 400
    if len(text) > 10000:
        record_error("invalid_input", "text exceeded 10000 characters")
        return jsonify({"error": "Message is too long. Maximum length is 10000 characters."}), 400
    try:
        model = load_model()
        result = predict_text(text, model)
        result["lime_explanation"] = explain_text(text, model, max_features=8)
        result["shap_explanation"] = explain_shap(text, model, max_features=12)
        scan_id = save_scan(text, result)
        result["scan_id"] = scan_id
        elapsed = (time.perf_counter() - started) * 1000
        record_prediction(result["scam_probability"] / 100.0, elapsed, success=True)
        return jsonify(result)
    except FileNotFoundError as exc:
        record_error("model_missing", str(exc))
        return jsonify({"error": str(exc)}), 503
    except Exception as exc:
        record_error("scan_failed", str(exc))
        app.logger.exception("Scan failed")
        return jsonify({"error": "Scan failed. Please try again."}), 500


@app.post("/api/bulk")
@limiter.limit(os.getenv("RATE_LIMIT_BULK", "5 per minute"))
def bulk():
    started = time.perf_counter()
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "Upload a CSV file."}), 400
    if not uploaded.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only CSV files are accepted."}), 400
    try:
        payload = uploaded.stream.read(app.config["MAX_CONTENT_LENGTH"] + 1)
        if len(payload) > app.config["MAX_CONTENT_LENGTH"]:
            return jsonify({"error": "CSV file exceeds the upload limit."}), 413
        text = payload.decode("utf-8-sig")
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows:
            return jsonify({"error": "CSV has no rows."}), 400
        if len(rows) > 1000:
            return jsonify({"error": "Maximum bulk size is 1000 rows."}), 400
        model = load_model()
        output = []
        text_col = next((key for key in rows[0] if key.lower() in {"text", "message", "email", "body", "content"}), list(rows[0])[0])
        for row in rows:
            message = str(row.get(text_col, ""))[:10000]
            if len(message) < 4:
                continue
            result = predict_text(message, model)
            scan_id = save_scan(message, result)
            result["scan_id"] = scan_id
            output.append({"text": message, **result})
        elapsed = (time.perf_counter() - started) * 1000
        record_prediction(0, elapsed, success=True, details={"bulk_rows": len(output)})
        return jsonify({"count": len(output), "results": output})
    except UnicodeDecodeError:
        return jsonify({"error": "CSV must be UTF-8 encoded."}), 400
    except FileNotFoundError as exc:
        record_error("model_missing", str(exc))
        return jsonify({"error": str(exc)}), 503
    except Exception as exc:
        record_error("bulk_failed", str(exc))
        app.logger.exception("Bulk scan failed")
        return jsonify({"error": "Bulk scan failed. Please validate the CSV and try again."}), 400


@app.post("/api/feedback")
@limiter.limit(os.getenv("RATE_LIMIT_FEEDBACK", "20 per minute"))
def feedback():
    data = request.get_json(silent=True) or {}
    scan_id = str(data.get("scan_id", ""))[:64]
    predicted = str(data.get("predicted_label", ""))[:32]
    expected = str(data.get("expected_label", "")).lower()[:32]
    comment = str(data.get("comment", ""))[:1000]
    if expected not in {"safe", "scam", "phishing"}:
        return jsonify({"error": "Expected label must be safe, scam or phishing."}), 400
    if not predicted:
        return jsonify({"error": "Predicted label is required."}), 400
    record_id = save_feedback(scan_id, predicted, expected, comment)
    return jsonify({"status": "recorded", "feedback_id": record_id})


@app.get("/api/history")
def history():
    return jsonify(get_history())


@app.get("/api/feedback")
def feedback_history():
    return jsonify(get_feedback())


@app.get("/api/feedback/summary")
def feedback_summary_route():
    return jsonify(feedback_summary())


@app.get("/api/metrics")
def metrics():
    if not METRICS_PATH.exists():
        return jsonify({"error": "Metrics not found. Run training first."}), 404
    return jsonify(json.loads(METRICS_PATH.read_text()))


@app.get("/api/model-comparison")
def model_comparison():
    items = []
    for path in [METRICS_PATH, REPORTS / "bigru_metrics.json"]:
        if path.exists():
            data = json.loads(path.read_text())
            metrics_data = data.get("overall", data)
            items.append({
                "model": data.get("model", "Model"),
                "accuracy": metrics_data.get("accuracy", 0),
                "precision": metrics_data.get("precision", 0),
                "recall": metrics_data.get("recall", 0),
                "f1_score": metrics_data.get("f1_score", 0),
                "roc_auc": metrics_data.get("roc_auc"),
                "pr_auc": metrics_data.get("pr_auc"),
            })
    return jsonify(items)


@app.get("/api/monitoring")
def monitoring():
    return jsonify(monitoring_summary())


@app.get("/api/report")
def report():
    p = REPORTS / "confusion_matrix.png"
    if not p.exists():
        return jsonify({"error": "Report image not generated yet."}), 404
    return send_file(p, as_attachment=True, download_name="ScanGuard_Confusion_Matrix.png")


@app.get("/api/history/download")
def history_download():
    from .config import HISTORY_PATH
    if not HISTORY_PATH.exists():
        return jsonify({"error": "No scans saved yet."}), 404
    return send_file(HISTORY_PATH, as_attachment=True, download_name="ScanGuard_Scan_History.csv")


@app.errorhandler(413)
def upload_too_large(_error):
    return jsonify({"error": "Uploaded file is too large."}), 413
