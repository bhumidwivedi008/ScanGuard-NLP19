import csv
import hashlib
import uuid
import datetime
from pathlib import Path

from .config import HISTORY_PATH
from .database import session_scope, ScanRecord, FeedbackRecord


def save_scan(text, result):
    scan_id = uuid.uuid4().hex
    raw = str(text or "")
    preview = raw[:500]
    row = {
        "scan_id": scan_id,
        "text_preview": preview,
        "text_hash": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "label": result.get("label", "UNKNOWN"),
        "scam_probability": float(result.get("scam_probability", 0) or 0),
        "risk_level": result.get("risk_level", "Low"),
        "model_version": result.get("model_version", "tfidf-logistic-v1"),
        "features": result.get("features", {}),
        "threat_intelligence": result.get("url_intelligence", {}),
    }
    try:
        with session_scope() as session:
            session.add(ScanRecord(**row))
            session.commit()
    except Exception:
        pass

    # Backward-compatible CSV mirror for download and legacy integrations.
    exists = HISTORY_PATH.exists()
    csv_row = {
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "scan_id": scan_id,
        "text": preview,
        "label": row["label"],
        "scam_probability": row["scam_probability"],
        "risk_level": row["risk_level"],
        "model_version": row["model_version"],
    }
    try:
        with HISTORY_PATH.open("a", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=csv_row.keys())
            if not exists:
                writer.writeheader()
            writer.writerow(csv_row)
    except Exception:
        pass
    return scan_id


def get_history(limit=100):
    try:
        from sqlalchemy import desc
        with session_scope() as session:
            records = session.query(ScanRecord).order_by(desc(ScanRecord.timestamp)).limit(limit).all()
            return [{
                "timestamp": r.timestamp.isoformat(timespec="seconds"),
                "scan_id": r.scan_id,
                "text": r.text_preview,
                "label": r.label,
                "scam_probability": r.scam_probability,
                "risk_level": r.risk_level,
                "model_version": r.model_version,
            } for r in records]
    except Exception:
        if not HISTORY_PATH.exists():
            return []
        with HISTORY_PATH.open(encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        return rows[-limit:][::-1]


def migrate_legacy_history():
    if not HISTORY_PATH.exists():
        return 0
    migrated = 0
    try:
        with HISTORY_PATH.open(encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        with session_scope() as session:
            existing = session.query(ScanRecord).count()
            if existing:
                return 0
            for row in rows:
                text = row.get("text", "")
                session.add(ScanRecord(
                    scan_id=row.get("scan_id") or uuid.uuid4().hex,
                    text_preview=text[:500],
                    text_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    label=row.get("label", "UNKNOWN"),
                    scam_probability=float(row.get("scam_probability", 0) or 0),
                    risk_level=row.get("risk_level", "Low"),
                    model_version=row.get("model_version", "legacy-csv"),
                ))
                migrated += 1
            session.commit()
    except Exception:
        return 0
    return migrated


def save_feedback(scan_id, predicted_label, expected_label, comment=""):
    with session_scope() as session:
        record = FeedbackRecord(
            scan_id=scan_id,
            predicted_label=predicted_label,
            expected_label=expected_label,
            comment=comment[:1000],
        )
        session.add(record)
        session.commit()
        return record.id


def get_feedback(limit=100):
    with session_scope() as session:
        records = session.query(FeedbackRecord).order_by(FeedbackRecord.timestamp.desc()).limit(limit).all()
        return [{
            "timestamp": r.timestamp.isoformat(timespec="seconds"),
            "scan_id": r.scan_id,
            "predicted_label": r.predicted_label,
            "expected_label": r.expected_label,
            "comment": r.comment,
        } for r in records]


def feedback_summary():
    with session_scope() as session:
        records = session.query(FeedbackRecord).all()
        total = len(records)
        correct = sum(
            1 for r in records
            if ("scam" if "phish" in r.expected_label.lower() or r.expected_label.lower() == "scam" else "safe")
            == ("scam" if "phish" in r.predicted_label.lower() or "scam" in r.predicted_label.lower() else "safe")
        )
        return {"total": total, "correct": correct, "incorrect": total - correct}
