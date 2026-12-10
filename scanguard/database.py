import os
from datetime import datetime, timezone
from sqlalchemy import create_engine, Column, Integer, String, Float, Text, DateTime, Boolean, JSON, select, func
from sqlalchemy.orm import declarative_base, Session

Base = declarative_base()


class ScanRecord(Base):
    __tablename__ = "scan_records"
    id = Column(Integer, primary_key=True)
    scan_id = Column(String(64), unique=True, nullable=False, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    text_preview = Column(Text, nullable=False)
    text_hash = Column(String(64), nullable=False, index=True)
    label = Column(String(32), nullable=False)
    scam_probability = Column(Float, nullable=False)
    risk_level = Column(String(16), nullable=False)
    model_version = Column(String(64), nullable=False)
    features = Column(JSON, nullable=True)
    threat_intelligence = Column(JSON, nullable=True)


class FeedbackRecord(Base):
    __tablename__ = "feedback_records"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    scan_id = Column(String(64), index=True, nullable=True)
    predicted_label = Column(String(32), nullable=False)
    expected_label = Column(String(32), nullable=False)
    comment = Column(Text, nullable=True)


class MonitoringEvent(Base):
    __tablename__ = "monitoring_events"
    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False, index=True)
    event_type = Column(String(32), nullable=False)
    latency_ms = Column(Float, nullable=True)
    probability = Column(Float, nullable=True)
    success = Column(Boolean, default=True, nullable=False)
    details = Column(JSON, nullable=True)


_engine = None


def get_database_url():
    url = os.getenv("DATABASE_URL", "sqlite:///reports/scanguard.db")
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql://", 1)
    return url


def get_engine():
    global _engine
    if _engine is None:
        url = get_database_url()
        kwargs = {"pool_pre_ping": True}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
        _engine = create_engine(url, **kwargs)
    return _engine


def init_database():
    engine = get_engine()
    Base.metadata.create_all(engine)


def session_scope():
    init_database()
    return Session(get_engine())
