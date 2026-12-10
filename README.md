# ScanGuard — Advanced Multi-Signal Phishing Intelligence Platform

ScanGuard combines calibrated text classification, engineered security features, URL/domain intelligence, Hinglish and Unicode analysis, LIME/SHAP-style explanations, analyst feedback, SQL persistence and monitoring.

## Core stack

- Flask and Gunicorn
- TF-IDF + engineered features + calibrated Logistic Regression
- Optional existing BiGRU, enabled only with `ENABLE_BIGRU=true`
- LIME and SHAP LinearExplainer for feature explanations
- SQLAlchemy with SQLite locally and PostgreSQL through `DATABASE_URL`
- Flask-Limiter
- Domain/DNS analysis and optional Google Safe Browsing/VirusTotal checks
- GitHub Actions, Docker and Render configuration

## Start on Windows

```bat
setup.bat
python train.py
run.bat
```

Open `http://127.0.0.1:5000`.

## Training and evaluation

```bat
python train.py
```

Training uses real local datasets from `data/raw/`, performs an 80/20 stratified split and prints five-fold cross-validation results. It saves:

- `models/tfidf_logistic.joblib`
- `reports/metrics.json`
- `reports/confusion_matrix.png`
- `reports/evaluation_curves.json`

The report includes accuracy, precision, recall, F1, ROC-AUC, PR-AUC, Brier score, confusion matrix, classification report, source/type slices and cross-validation fold results.

## Optional BiGRU

The existing BiGRU is not enabled by default because it can exceed low-memory Render deployments. To train and explicitly enable it:

```bat
pip install -r requirements-deep.txt
python train_bigru.py
set ENABLE_BIGRU=true
python app.py
```

When enabled, the ensemble uses fitted F1 scores from `reports/metrics.json` and `reports/bigru_metrics.json` as model weights. If the artifact or PyTorch runtime is unavailable, prediction continues with the TF-IDF model. It is not silently replaced with fake predictions.

## Database

The default database is `sqlite:///reports/scanguard.db`. Set a PostgreSQL URL to use PostgreSQL:

```text
DATABASE_URL=postgresql://user:password@host/database
```

At startup, existing `reports/scan_history.csv` rows are migrated once. CSV export remains available.

## External threat intelligence

Threat providers are optional. Configure environment variables:

```text
GOOGLE_SAFE_BROWSING_API_KEY=...
VIRUSTOTAL_API_KEY=...
```

If no key is configured, the API returns a real `not_configured` status. It never generates fake malicious matches. Provider calls have short timeouts and only extracted URLs are sent.

## Security configuration

```text
MAX_UPLOAD_BYTES=2097152
RATE_LIMIT_DEFAULT=100 per minute
RATE_LIMIT_SCAN=30 per minute
RATE_LIMIT_BULK=5 per minute
RATE_LIMIT_FEEDBACK=20 per minute
RATE_LIMIT_STORAGE_URI=memory://
DECISION_THRESHOLD=0.4417
```

The application includes security headers, request-size limits, row limits, CSV validation, rate limiting and sanitized error responses.

## API endpoints

- `GET /` — advanced dashboard
- `POST /api/scan` — single message intelligence scan
- `POST /api/bulk` — UTF-8 CSV scan, maximum 1000 rows and 2 MB
- `POST /api/feedback` — analyst correction
- `GET /api/feedback` — recent feedback
- `GET /api/feedback/summary` — feedback accuracy summary
- `GET /api/history` — recent database history
- `GET /api/history/download` — CSV history export
- `GET /api/metrics` — detailed training/evaluation report
- `GET /api/model-comparison` — available model metrics
- `GET /api/monitoring` — latency, errors and prediction monitoring
- `GET /api/report` — confusion matrix download

## Premium cybersecurity dashboard

The frontend is a responsive dark-navy analyst workspace with:

- Sidebar navigation and overview, threat scan, bulk, history, model, feedback and monitoring views
- Real held-out model metrics and monitoring telemetry
- Safe, Suspicious and Malicious risk presentation
- LIME and SHAP/linear contribution tabs
- URL/domain and threat-provider evidence
- Searchable/filterable history
- Drag-and-drop bulk CSV scanning with progress and export
- Responsive desktop, tablet and mobile layouts
- Loading, empty, success and error states

All charts and dashboard values are populated by `/api/metrics`, `/api/monitoring`, `/api/history`, `/api/feedback`, `/api/model-comparison` and `/api/scan`. No decorative chart uses invented data.

## Docker

```bat
docker build -t scanguard-nlp19 .
docker run --rm -p 5000:5000 -e PORT=5000 scanguard-nlp19
```

Docker remains deployable without PyTorch. Enable the optional BiGRU only in a memory-sized worker/container.

## Render

`render.yaml` uses one Gunicorn worker and two threads, keeps BiGRU disabled and disables external provider calls until keys are configured. SQLite storage is ephemeral on Render. Use `DATABASE_URL` with managed PostgreSQL for persistent data.

## Clean installation and runtime data

```bat
setup.bat
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe train.py
.\venv\Scripts\python.exe app.py
```

Open `http://127.0.0.1:5000`. The final archive excludes runtime history and database records. SQLite creates `reports/scanguard.db` automatically on first use. `reports/scan_history.csv` is preserved as a header-only backward-compatible export/migration file and may grow with application use.

Both runtime files are intentionally ignored by Git:

```text
reports/scanguard.db
reports/scanguard.db-*
reports/scan_history.csv
```

Do not commit real production scans or feedback unless explicitly approved.

## Verification

```bat
python -m unittest discover -s tests -v
python -m compileall -q app.py scanguard tests
python -m scanguard.context_eval
```

For browser interaction tests, install the optional Node test dependency and run:

```bat
npm install --save-dev @playwright/test
npx playwright install chromium
npx playwright test tests/dashboard.e2e.spec.js tests/dashboard.resilience.spec.js
```

## Tests

```bat
python -m unittest discover -s tests -v
python -m pytest tests -v
```

## Known limitations

- External threat reputation cannot work without provider keys or network access.
- URL redirect/DNS checks are evidence, not definitive malware verdicts.
- Hinglish detection is rule-assisted and must be retrained with representative Hinglish data for production accuracy.
- SHAP is integrated using exact linear feature contributions for the Logistic Regression pipeline; it is not a transformer SHAP implementation.
- Redis, GPU inference and enterprise sandbox detonation are intentionally outside the lightweight default deployment.
- Free Render memory and CPU remain constrained; transformer and OCR workloads require a dedicated worker or external inference service.

## Banking false-positive hardening

ScanGuard now combines the calibrated text model with contextual safe/malicious evidence:

- Legitimate evidence: official application, no-action-required language, successful payments, refunded/credited transactions, and explicit OTP/PIN non-sharing notices.
- Malicious evidence: credential requests, account threats, urgency, payment fees, and action-link combinations.
- Isolated words such as `bank`, `account`, `payment`, `statement`, `OTP` and `PIN` are not highlighted or treated as proof by themselves.
- The live score is only context-adjusted when safe evidence is present without malicious evidence.

Training includes `data/sample/banking_hard_negatives.csv`. Dedicated evaluation is saved to `reports/context_regression.json` and can be rerun with:

```bat
python -m scanguard.context_eval
```

The automated suite includes legitimate banking, payment, OTP, delivery and transaction examples plus genuine phishing examples containing similar keywords.

