"""
FastAPI Web Application for the Email Phishing Detector.

Stateless HTTP service designed to run behind an AWS Application Load Balancer
across multiple EC2 instances sharing an Amazon RDS database.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.database import ScanRecord, check_db_connection, engine, get_db, init_db
from app.detector import analyze_email

# ---------------------------------------------------------------------------
# Configuration & Structured Logging (CloudWatch Logs friendly)
# ---------------------------------------------------------------------------

APP_VERSION = "1.0.0"
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB upload limit
ALLOWED_EXTENSIONS = {".eml", ".txt"}
STATIC_DIR = Path(__file__).resolve().parent / "static"


def get_instance_name() -> str:
    """Return EC2/host identifier so users can see ALB load distribution."""
    return os.getenv("INSTANCE_NAME") or socket.gethostname()


class JsonLogFormatter(logging.Formatter):
    """Emit structured JSON log lines for effortless CloudWatch Logs Insights queries."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry: dict[str, Any] = {
            "timestamp": self.formatTime(record, datefmt="%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "instance": get_instance_name(),
            "message": record.getMessage(),
        }
        for extra_key in (
            "method",
            "path",
            "status_code",
            "duration_ms",
            "scan_id",
            "verdict",
            "risk_score",
        ):
            if hasattr(record, extra_key):
                log_entry[extra_key] = getattr(record, extra_key)
        if record.exc_info:
            log_entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_entry)


def configure_logging() -> logging.Logger:
    log_level = os.getenv("LOG_LEVEL", "INFO").upper()
    app_logger = logging.getLogger("phishing_detector")
    app_logger.setLevel(log_level)
    app_logger.handlers.clear()

    formatter = JsonLogFormatter()

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    app_logger.addHandler(stream_handler)

    log_file = os.getenv("APP_LOG_FILE", "").strip()
    if log_file:
        try:
            Path(log_file).parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(formatter)
            app_logger.addHandler(file_handler)
        except OSError as exc:
            app_logger.warning("Could not open APP_LOG_FILE %s: %s", log_file, exc)

    return app_logger


logger = configure_logging()


# ---------------------------------------------------------------------------
# FastAPI Lifespan & App Initialization
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    logger.info(
        "Application started (db_dialect=%s, instance=%s)",
        engine.dialect.name,
        get_instance_name(),
    )
    yield
    logger.info("Application shutting down")


app = FastAPI(
    title="Email Phishing Detector",
    version=APP_VERSION,
    description="Stateless Email Phishing Detector API built for AWS High Availability.",
    lifespan=lifespan,
)

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# ---------------------------------------------------------------------------
# Request Logging Middleware
# ---------------------------------------------------------------------------


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    # Skip noisy static asset logs at INFO level while logging all API & health traffic
    if not request.url.path.startswith("/static"):
        logger.info(
            "HTTP request processed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            },
        )
    response.headers["X-Served-By"] = get_instance_name()
    return response


# ---------------------------------------------------------------------------
# Request / Response Schemas
# ---------------------------------------------------------------------------


class RawEmailRequest(BaseModel):
    raw_text: str = Field(..., min_length=1, description="Raw .eml or .txt email content")
    filename: str = Field(
        default="pasted_email.txt",
        max_length=255,
        description="Display label for the pasted email",
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _run_and_persist_scan(raw_content: str, filename: str, db: Session) -> dict[str, Any]:
    try:
        result = analyze_email(raw_content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record = ScanRecord(
        filename=filename[:255],
        sender=result.sender[:320],
        subject=result.subject[:500],
        risk_score=result.risk_score,
        verdict=result.verdict,
        is_phishing=result.is_phishing,
        summary=result.summary,
        indicators_json=json.dumps([ind.to_dict() for ind in result.indicators]),
        extracted_urls_json=json.dumps(result.extracted_urls),
        detected_attachments_json=json.dumps(result.detected_attachments),
        served_by=get_instance_name(),
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    logger.info(
        "Email scan completed",
        extra={
            "scan_id": record.id,
            "verdict": record.verdict,
            "risk_score": record.risk_score,
        },
    )
    return record.to_dict(include_details=True)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@app.get("/", include_in_schema=False)
def serve_frontend():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend UI not found.")
    return FileResponse(str(index_path))


@app.get("/health")
def health_check(db: Session = Depends(get_db)):
    """ALB Target Group health check endpoint."""
    try:
        check_db_connection(db)
    except Exception as exc:
        logger.error("Health check failed: database unreachable (%s)", exc)
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "database": "unreachable",
                "instance": get_instance_name(),
            },
        )
    return {
        "status": "ok",
        "database": "connected",
        "db_dialect": db.bind.dialect.name if db.bind else "unknown",
        "instance": get_instance_name(),
        "version": APP_VERSION,
    }


@app.get("/api/info")
def runtime_info(db: Session = Depends(get_db)):
    """Lightweight runtime metadata for the UI status header."""
    return {
        "app": "Email Phishing Detector",
        "version": APP_VERSION,
        "instance": get_instance_name(),
        "db_dialect": db.bind.dialect.name if db.bind else "unknown",
    }


@app.post("/api/scan")
async def scan_email_upload(
    file: Optional[UploadFile] = File(default=None),
    raw_text: Optional[str] = Form(default=None),
    filename: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Scan an uploaded .eml/.txt file OR raw email text submitted as form data."""
    if file is not None and file.filename:
        ext = Path(file.filename).suffix.lower()
        if ext and ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Unsupported file type. Please upload a .eml or .txt email file.",
            )
        raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="File exceeds maximum allowed size of 2 MB.",
            )
        content = raw_bytes.decode("utf-8", errors="replace")
        label = Path(file.filename).name
    elif raw_text and raw_text.strip():
        if len(raw_text.encode("utf-8")) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Email content exceeds maximum allowed size of 2 MB.",
            )
        content = raw_text
        label = (filename or "pasted_email.txt").strip() or "pasted_email.txt"
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either a .eml/.txt file upload or raw email text.",
        )

    return _run_and_persist_scan(content, label, db)


@app.post("/api/scan/text")
def scan_email_json(payload: RawEmailRequest, db: Session = Depends(get_db)):
    """Scan raw email text submitted via a JSON payload."""
    if len(payload.raw_text.encode("utf-8")) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail="Email content exceeds maximum allowed size of 2 MB.",
        )
    return _run_and_persist_scan(payload.raw_text, payload.filename, db)


@app.get("/api/history")
def list_scan_history(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Return recent scans (newest first) and aggregate risk counts."""
    records = (
        db.query(ScanRecord)
        .order_by(desc(ScanRecord.created_at), desc(ScanRecord.id))
        .limit(limit)
        .all()
    )

    counts_query = (
        db.query(ScanRecord.verdict, func.count(ScanRecord.id))
        .group_by(ScanRecord.verdict)
        .all()
    )
    verdict_counts = {verdict: count for verdict, count in counts_query}
    total = sum(verdict_counts.values())

    return {
        "stats": {
            "total": total,
            "high": verdict_counts.get("High", 0),
            "medium": verdict_counts.get("Medium", 0),
            "low": verdict_counts.get("Low", 0),
        },
        "items": [rec.to_dict(include_details=False) for rec in records],
    }


@app.get("/api/history/{scan_id}")
def get_scan_detail(scan_id: int, db: Session = Depends(get_db)):
    """Retrieve a single scan record along with all detected indicators."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    return record.to_dict(include_details=True)


@app.delete("/api/history/{scan_id}")
def delete_scan_record(scan_id: int, db: Session = Depends(get_db)):
    """Delete a scan record from history."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} not found.")
    db.delete(record)
    db.commit()
    return {"deleted": True, "id": scan_id}
