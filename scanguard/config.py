from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
DATA_RAW = ROOT / "data" / "raw"
DATA_SAMPLE = ROOT / "data" / "sample"
MODELS = ROOT / "models"
REPORTS = ROOT / "reports"
MODEL_PATH = MODELS / "tfidf_logistic.joblib"
METRICS_PATH = REPORTS / "metrics.json"
HISTORY_PATH = REPORTS / "scan_history.csv"
for p in (DATA_RAW, DATA_SAMPLE, MODELS, REPORTS): p.mkdir(parents=True, exist_ok=True)
