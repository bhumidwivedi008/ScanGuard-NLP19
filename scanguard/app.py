
from flask import Flask, render_template, request, jsonify, send_file
import io
import csv
import json

from .predict import predict_text, load_model
from .explain import explain_text
from .storage import save_scan, get_history
from .config import METRICS_PATH, REPORTS

app = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static",
    static_url_path="/static"
)


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/scan")
def scan():
    data = request.get_json(silent=True) or {}
    text = data.get("text", "").strip()

    if len(text) < 4:
        return jsonify({
            "error": "Please enter a message with at least 4 characters."
        }), 400

    try:
        model = load_model()
        result = predict_text(text, model)

        # BiGRU disabled on Render free tier
        result["bigru_prediction"] = {
            "label": "Disabled on Render free tier",
            "scam_probability": None
        }

        # Lightweight LIME explanation
        result["lime_explanation"] = explain_text(
            text,
            model,
            max_features=8
        )

        save_scan(text, result)

        return jsonify(result)

    except FileNotFoundError as e:
        return jsonify({"error": str(e)}), 503

    except Exception:
        app.logger.exception("Scan failed")
        return jsonify({"error": "Scan failed. Please try again."}), 500


@app.post("/api/bulk")
def bulk():
    f = request.files.get("file")

    if not f:
        return jsonify({"error": "Upload a CSV file."}), 400

    try:
        rows = list(
            csv.DictReader(
                io.StringIO(f.stream.read().decode("utf-8-sig"))
            )
        )

        if not rows:
            return jsonify({"error": "CSV has no rows."}), 400

        model = load_model()
        output = []

        text_col = next(
            (
                k for k in rows[0]
                if k.lower() in {
                    "text", "message", "email", "body", "content"
                }
            ),
            list(rows[0])[0]
        )

        for row in rows:
            result = predict_text(row.get(text_col, ""), model)
            output.append({
                "text": row.get(text_col, ""),
                **result
            })

        return jsonify({
            "count": len(output),
            "results": output
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.get("/api/history")
def history():
    return jsonify(get_history())


@app.get("/api/metrics")
def metrics():
    if not METRICS_PATH.exists():
        return jsonify({
            "error": "Metrics not found. Run training first."
        }), 404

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
                "f1_score": metrics_data.get("f1_score", 0)
            })

    return jsonify(items)


@app.get("/api/report")
def report():
    p = REPORTS / "confusion_matrix.png"

    if not p.exists():
        return jsonify({
            "error": "Report image not generated yet."
        }), 404

    return send_file(
        p,
        as_attachment=True,
        download_name="ScanGuard_Confusion_Matrix.png"
    )


@app.get("/api/history/download")
def history_download():
    from .config import HISTORY_PATH

    if not HISTORY_PATH.exists():
        return jsonify({"error": "No scans saved yet."}), 404

    return send_file(
        HISTORY_PATH,
        as_attachment=True,
        download_name="ScanGuard_Scan_History.csv"
    )
