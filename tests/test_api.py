"""
API & Database integration tests for the Email Phishing Detector web app.

Uses an isolated temporary SQLite database so tests never touch local dev data.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import Base, build_engine, get_db
from app.main import app

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestPhishingDetectorAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        db_path = Path(self._tmpdir.name) / "test_scans.db"
        self.test_engine = build_engine(f"sqlite:///{db_path.as_posix()}")
        Base.metadata.create_all(bind=self.test_engine)
        self.TestingSessionLocal = sessionmaker(
            autocommit=False, autoflush=False, bind=self.test_engine, future=True
        )

        def override_get_db():
            db = self.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)

    def tearDown(self) -> None:
        app.dependency_overrides.clear()
        self.test_engine.dispose()
        self._tmpdir.cleanup()

    def test_health_endpoint_returns_200_ok(self) -> None:
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["database"], "connected")
        self.assertIn("instance", body)

    def test_root_serves_frontend_html(self) -> None:
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/html", resp.headers["content-type"])
        self.assertIn("Email Phishing Detector", resp.text)

    def test_scan_file_upload_persists_to_history(self) -> None:
        sample_bytes = (SAMPLES_DIR / "phishing_paypal_spoof.eml").read_bytes()
        resp = self.client.post(
            "/api/scan",
            files={"file": ("phishing_paypal_spoof.eml", sample_bytes, "message/rfc822")},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["verdict"], "High")
        self.assertGreaterEqual(data["risk_score"], 60)
        self.assertEqual(data["filename"], "phishing_paypal_spoof.eml")
        self.assertGreater(len(data["indicators"]), 0)

        scan_id = data["id"]

        # Verify history endpoint returns the persisted record
        hist = self.client.get("/api/history").json()
        self.assertEqual(hist["stats"]["total"], 1)
        self.assertEqual(hist["stats"]["high"], 1)
        self.assertEqual(hist["items"][0]["id"], scan_id)

        # Verify single-record detail retrieval
        detail = self.client.get(f"/api/history/{scan_id}").json()
        self.assertEqual(detail["id"], scan_id)
        self.assertEqual(len(detail["indicators"]), len(data["indicators"]))

    def test_scan_raw_text_json_endpoint(self) -> None:
        sample_text = (SAMPLES_DIR / "legitimate_work_email.txt").read_text(encoding="utf-8")
        resp = self.client.post(
            "/api/scan/text",
            json={"raw_text": sample_text, "filename": "team_sync.txt"},
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["verdict"], "Low")
        self.assertFalse(data["is_phishing"])
        self.assertEqual(data["filename"], "team_sync.txt")

    def test_rejects_unsupported_file_extension(self) -> None:
        resp = self.client.post(
            "/api/scan",
            files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
        )
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Unsupported file type", resp.json()["detail"])

    def test_rejects_empty_scan_request(self) -> None:
        resp = self.client.post("/api/scan")
        self.assertEqual(resp.status_code, 400)

    def test_delete_history_record(self) -> None:
        sample_text = (SAMPLES_DIR / "phishing_hr_urgent.txt").read_text(encoding="utf-8")
        created = self.client.post(
            "/api/scan/text", json={"raw_text": sample_text, "filename": "hr.txt"}
        ).json()
        scan_id = created["id"]

        del_resp = self.client.delete(f"/api/history/{scan_id}")
        self.assertEqual(del_resp.status_code, 200)
        self.assertTrue(del_resp.json()["deleted"])

        missing = self.client.get(f"/api/history/{scan_id}")
        self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
