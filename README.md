# ScanGuard — NLP-19 Scam & Phishing Message Detector

A modular, student-friendly project that analyzes SMS, UPI-related messages and email text for scam/phishing indicators.

## Features
- TF-IDF (unigrams + bigrams) with Logistic Regression baseline
- Numerical feature engineering: URL count, raw-IP links, HTTP links, risky TLDs, urgency, credential requests, money language, threat language, digit/uppercase ratios, etc.
- BiGRU deep-learning model (`train_bigru.py`), also used in live single-message scans
- LIME text explanation
- Risk estimate, rule-based suspicious phrases, and highlighted indicators
- CSV batch scan, scan history CSV, model metrics and confusion matrix
- Flask frontend/backend, separated into modules

## Quick start (Windows)
1. Extract the ZIP.
2. Open the `ScanGuard_NLP19` folder in VS Code.
3. Run `setup.bat` (installs baseline and PyTorch dependencies).
4. Run `train.bat` OR in VS Code terminal:
   ```powershell
   .\venv\Scripts\Activate.ps1
   python train.py
   ```
   Training uses the labelled datasets supplied in the `data/raw/` and `data/sample/` folders. Automatic dataset downloading is not implemented.
5. Run `run.bat` or `python app.py`.
6. Open http://127.0.0.1:5000

## BiGRU training and live scanning
The setup script installs the deep-learning requirements, including PyTorch. To install them separately:
```powershell
pip install -r requirements-deep.txt
python train_bigru.py
```
The live single-message scan returns predictions from both TF-IDF and BiGRU. Bulk CSV scanning currently uses TF-IDF. Retraining BiGRU saves `models/bigru.pt` and `reports/bigru_metrics.json`. CPU training is supported; GPU is used automatically if available.

## Dataset information
- UCI SMS Spam Collection: `data/raw/uci_sms/SMSSpamCollection`; labels `ham=0`, `spam=1`.
- Labelled phishing email dataset: `data/raw/clean_phishing_emails.csv`; labels `legitimate=0`, `phishing=1`.
- Starter examples: `data/sample/starter_messages.csv`.
- All required training datasets are expected to be present locally. Automatic downloading is not implemented.

## CSV batch format
Use a column named `text`, `message`, `email`, `body`, or `content`. If none is found, the first column is used.

## API endpoints
- `POST /api/scan` JSON: `{ "text": "message here" }`
- `POST /api/bulk` file upload: CSV
- `GET /api/metrics`
- `GET /api/history`
- `GET /api/history/download`
- `GET /api/report` confusion matrix image

## Notes / limitations
- A probability is a model score, not a guarantee. The training sample is a mixed corpus and may not represent modern scams or local language messages.
- SMS spam is not identical to phishing; the project groups suspicious spam/scam content for the assignment's binary classification.
- LIME is an explanation of the trained model's local behavior, not proof that a phrase is malicious.
- This project is an educational prototype. Do not click suspicious links or share OTP/PINs; verify through official bank apps and contact details.

## Project layout
```
scanguard/       dataset loading, features, training, prediction, explainability, storage, Flask routes
static/         CSS and frontend JavaScript
templates/      web page
models/         trained model artifact (generated)
reports/        metrics/history/confusion matrix (generated)
data/sample/    included starter examples
data/raw/       downloaded datasets (generated)
```

## Assignment requirement checklist
- [x] TF-IDF + feature engineering
- [x] Logistic Regression baseline classifier
- [x] BiGRU model code and separate training/evaluation (optional install)
- [x] LIME explanations (dependency included; explanation endpoint used by UI)
- [x] SMS and email text paths in app
- [x] Scam risk probability and suspicious-phrase indicators
- [x] Precision, recall, F1, accuracy, confusion matrix
- [x] Real-time web checker and bulk CSV upload
- [x] Downloadable scan-history CSV
- [x] Modular Python files and frontend/backend

## Quick test
After installing requirements, run:
```powershell
python -m unittest discover -s tests
```
## Dataset Requirements

The training loader expects these local files:

- `data/raw/uci_sms/SMSSpamCollection`
- `data/raw/clean_phishing_emails.csv`
- `data/sample/starter_messages.csv`

UCI SMS labels: ham = 0, spam = 1.
Email labels: legitimate = 0, phishing = 1.

The datasets must be placed in these paths before training. Automatic dataset downloading is not implemented.

## BiGRU Model Note

The BiGRU model is trained and evaluated separately using `python train_bigru.py`.

It saves `models/bigru.pt` and `reports/bigru_metrics.json`.

The current Flask web application's live scanning endpoint uses the TF-IDF model. BiGRU is not integrated into live scanning.

## Recorded Evaluation Results

TF-IDF model:
- Accuracy: 96.15%
- Precision: 93.81%
- Recall: 94.34%
- F1-score: 94.07%

BiGRU model:
- Accuracy: 96.39%
- Precision: 95.79%
- Recall: 92.94%
- F1-score: 94.34%

Both models use the same cleaned dataset, stratified 80/20 train-test split, test_size=0.20 and random_state=42. The BiGRU vocabulary is built using training data only. Both models were evaluated on 3,327 test samples.

## Limitations

- Model scores are estimates, not guaranteed real-world probabilities.
- SMS spam is not identical to financial fraud or phishing.
- The datasets may not represent all modern scams or regional languages.
- LIME explains local model behavior; it does not prove malicious intent.
- ScanGuard is an educational prototype, not a replacement for bank security systems.

## Automated Tests

Run `python -m unittest discover -s tests -v` to execute the test suite.

