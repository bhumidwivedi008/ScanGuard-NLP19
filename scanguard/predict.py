import joblib
from .config import MODEL_PATH
from .features import extract_features, suspicious_phrases

def load_model():
    if not MODEL_PATH.exists(): raise FileNotFoundError("Model not trained yet. Run python train.py first.")
    return joblib.load(MODEL_PATH)

def predict_text(text, model=None):
    model=model or load_model(); text=str(text or "")
    probability=float(model.predict_proba([text])[0][1]); label="SCAM / PHISHING" if probability>=.5 else "LIKELY SAFE"
    risk="High" if probability>=.75 else "Medium" if probability>=.4 else "Low"
    return {"label":label,"scam_probability":round(probability*100,2),"safe_probability":round((1-probability)*100,2),"risk_level":risk,"features":extract_features(text),"suspicious_phrases":suspicious_phrases(text),"note":"Model estimate only. Never treat this score as proof; verify through official channels."}
