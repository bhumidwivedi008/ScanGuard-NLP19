import time
import threading
from collections import deque
from .database import session_scope, MonitoringEvent

_lock = threading.Lock()
_predictions = deque(maxlen=1000)
_events = deque(maxlen=500)
_errors = 0


def record_prediction(probability, latency_ms, success=True, details=None):
    item = {
        "timestamp": time.time(),
        "probability": float(probability),
        "latency_ms": float(latency_ms),
        "success": bool(success),
        "details": details or {},
    }
    global _errors
    with _lock:
        _predictions.append(item)
        _events.append(item)
        if not success:
            _errors += 1
    try:
        with session_scope() as session:
            session.add(MonitoringEvent(
                event_type="prediction",
                latency_ms=item["latency_ms"],
                probability=item["probability"],
                success=item["success"],
                details=item["details"],
            ))
            session.commit()
    except Exception:
        pass


def record_error(error_type, detail=""):
    global _errors
    with _lock:
        _errors += 1
        _events.append({"timestamp": time.time(), "event_type": error_type, "detail": detail[:500]})
    try:
        with session_scope() as session:
            session.add(MonitoringEvent(event_type="error", success=False, details={"type": error_type, "detail": detail[:500]}))
            session.commit()
    except Exception:
        pass


def monitoring_summary():
    with _lock:
        values = list(_predictions)
        event_count = len(_events)
        errors = _errors
    if values:
        probabilities = [v["probability"] for v in values]
        latencies = [v["latency_ms"] for v in values]
        mean_prob = sum(probabilities) / len(probabilities)
        mean_latency = sum(latencies) / len(latencies)
        p95 = sorted(latencies)[min(len(latencies)-1, int(len(latencies) * 0.95))]
    else:
        mean_prob = 0
        mean_latency = 0
        p95 = 0
    success_count = sum(1 for v in values if v["success"])
    return {
        "prediction_count": len(values),
        "success_count": success_count,
        "error_count": errors,
        "average_scam_probability": round(mean_prob, 4),
        "average_latency_ms": round(mean_latency, 2),
        "p95_latency_ms": round(p95, 2),
        "recent_event_count": event_count,
        "drift": {
            "status": "insufficient_data" if len(values) < 30 else "normal",
            "sample_size": len(values),
            "baseline": 0.5,
        },
    }
