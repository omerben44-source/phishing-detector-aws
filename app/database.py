"""
Database abstraction layer using SQLAlchemy.

Supports SQLite for zero-config local development and Amazon RDS (PostgreSQL / MySQL)
in production strictly via the DATABASE_URL environment variable.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Generator

from dotenv import load_dotenv
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text, create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, declarative_base, sessionmaker

load_dotenv()

Base = declarative_base()


def get_database_url() -> str:
    """Resolve DATABASE_URL with safe SQLite default for local development."""
    url = os.getenv("DATABASE_URL", "sqlite:///./phishing_scans.db").strip()
    if url.startswith("postgres://"):
        url = url.replace("postgres://", "postgresql+psycopg2://", 1)
    return url


def build_engine(database_url: str | None = None) -> Engine:
    """Create a SQLAlchemy engine tuned for either SQLite or RDS PostgreSQL/MySQL."""
    url = database_url or get_database_url()
    if url.startswith("sqlite"):
        return create_engine(
            url,
            connect_args={"check_same_thread": False},
            future=True,
        )
    return create_engine(
        url,
        pool_pre_ping=True,
        pool_recycle=300,
        pool_size=5,
        max_overflow=10,
        future=True,
    )


engine: Engine = build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


class ScanRecord(Base):
    """Persisted record of an email phishing scan (shared across all app instances)."""

    __tablename__ = "scan_records"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )
    filename = Column(String(255), nullable=False)
    sender = Column(String(320), nullable=False)
    subject = Column(String(500), nullable=False)
    risk_score = Column(Integer, nullable=False)
    verdict = Column(String(20), nullable=False, index=True)
    is_phishing = Column(Boolean, nullable=False, default=False)
    summary = Column(Text, nullable=False)
    indicators_json = Column(Text, nullable=False, default="[]")
    extracted_urls_json = Column(Text, nullable=False, default="[]")
    detected_attachments_json = Column(Text, nullable=False, default="[]")
    served_by = Column(String(128), nullable=False, default="local")

    def to_dict(self, include_details: bool = True) -> dict[str, Any]:
        created_iso = (
            self.created_at.isoformat()
            if isinstance(self.created_at, datetime)
            else str(self.created_at)
        )
        indicators = json.loads(self.indicators_json or "[]")
        payload: dict[str, Any] = {
            "id": self.id,
            "created_at": created_iso,
            "filename": self.filename,
            "sender": self.sender,
            "subject": self.subject,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "is_phishing": self.is_phishing,
            "summary": self.summary,
            "indicator_count": len(indicators),
            "served_by": self.served_by,
        }
        if include_details:
            payload["indicators"] = indicators
            payload["extracted_urls"] = json.loads(self.extracted_urls_json or "[]")
            payload["detected_attachments"] = json.loads(
                self.detected_attachments_json or "[]"
            )
        return payload


def init_db(target_engine: Engine | None = None) -> None:
    """Create database tables if they do not already exist."""
    Base.metadata.create_all(bind=target_engine or engine)


def check_db_connection(db: Session) -> bool:
    """Execute a lightweight query to verify database connectivity."""
    db.execute(text("SELECT 1"))
    return True


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a database session per request."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
