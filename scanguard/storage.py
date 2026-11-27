import csv, json, datetime
from .config import HISTORY_PATH

def save_scan(text,result):
    row={"timestamp":datetime.datetime.now().isoformat(timespec="seconds"),"text":text,"label":result["label"],"scam_probability":result["scam_probability"],"risk_level":result["risk_level"]}
    exists=HISTORY_PATH.exists()
    with HISTORY_PATH.open("a",newline="",encoding="utf-8") as f:
        w=csv.DictWriter(f,fieldnames=row.keys());
        if not exists: w.writeheader()
        w.writerow(row)

def get_history(limit=100):
    if not HISTORY_PATH.exists(): return []
    with HISTORY_PATH.open(encoding="utf-8") as f: rows=list(csv.DictReader(f))
    return rows[-limit:][::-1]
