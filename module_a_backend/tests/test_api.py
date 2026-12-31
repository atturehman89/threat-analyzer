r"""
tests/test_api.py - Day 6 automated API, safety, file upload, batch,
and adversarial test suite for Module A.

Run from module_a_backend/:
    .\venv\Scripts\python.exe -m unittest tests/test_api.py
"""

import io
import os
import sys
import time
import unittest
from unittest.mock import patch

_BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_PROJECT_ROOT = os.path.abspath(os.path.join(_BACKEND_DIR, ".."))
_SIGNALS_DIR = os.path.join(_PROJECT_ROOT, "module_a_signals")

for path in (_BACKEND_DIR, _SIGNALS_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import app as app_module  # noqa: E402
import config  # noqa: E402
import pipeline  # noqa: E402
import schemas  # noqa: E402
from adversarial_suite import get_adversarial_cases  # noqa: E402


class TestHealthAndErrors(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    def test_root_and_health(self):
        r_root = self.client.get("/")
        self.assertEqual(r_root.status_code, 200)
        self.assertEqual(r_root.get_json()["status"], "ok")

        r_health = self.client.get("/health")
        self.assertEqual(r_health.status_code, 200)
        self.assertEqual(r_health.get_json(), {"status": "ok", "module": "Module A"})

    def test_empty_and_malformed_requests(self):
        self.assertEqual(self.client.post("/analyze", json={"text": "   "}).status_code, 400)
        self.assertEqual(
            self.client.post("/analyze", data="{bad", content_type="application/json").status_code,
            400,
        )
        self.assertEqual(self.client.post("/analyze", json=["not", "dict"]).status_code, 400)

    def test_json_404_and_405(self):
        r404 = self.client.get("/nonexistent-route")
        self.assertEqual(r404.status_code, 404)
        self.assertIn("error", r404.get_json())

        r405 = self.client.delete("/health")
        self.assertEqual(r405.status_code, 405)
        self.assertIn("error", r405.get_json())


class TestAllTenCategories(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    def test_all_ten_categories(self):
        samples = [
            ("bomb_threats", "There is a bomb planted in the main hall, it will blast at 5 PM."),
            ("death_threats", "I will kill you and murder your family tonight."),
            ("extortion", "Pay me 50000 ransom or I will leak your private video."),
            ("phishing", "Your bank account is suspended. Update your kyc and share otp immediately."),
            ("financial_fraud", "You are a kbc lottery winner! Enter upi pin to receive refund."),
            ("malware", "Download challan.apk now and install app for traffic fine."),
            ("harassment", "You are a worthless loser and idiot, stop ignoring me."),
            ("hoax_misinformation", "Forward to 10 people: government giving free laptop scheme."),
            ("account_compromise", "Unauthorized login attempt detected, password changed successfully."),
            ("unknown_threat", "Hello, let us meet for lunch at 1 PM tomorrow."),
        ]
        for expected_cat, text in samples:
            r = self.client.post("/analyze", json={"text": text, "source_type": "sms"})
            self.assertEqual(r.status_code, 200)
            data = r.get_json()
            ok, probs = schemas.validate_response(data)
            self.assertTrue(ok, f"Schema invalid for {expected_cat}: {probs}")
            self.assertEqual(
                data["classification"]["threat_category"],
                expected_cat,
                f"Expected {expected_cat} for: {text}",
            )


class TestUploadsAndCleanup(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    def test_txt_png_mp3_and_disallowed_exe(self):
        # .txt read safely
        r_txt = self.client.post(
            "/analyze",
            data={"file": (io.BytesIO(b"Update kyc at http://bit.ly/x"), "msg.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_txt.status_code, 200)
        self.assertEqual(r_txt.get_json()["classification"]["threat_category"], "phishing")

        # .png Role 3 pending
        r_png = self.client.post(
            "/analyze",
            data={"file": (io.BytesIO(b"\x89PNG"), "shot.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_png.status_code, 200)
        self.assertEqual(r_png.get_json()["source_type"], "image_ocr")

        # .mp3 Role 3 connected
        r_mp3 = self.client.post(
            "/analyze",
            data={"file": (io.BytesIO(b"ID3"), "voice.mp3")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_mp3.status_code, 200)
        self.assertEqual(r_mp3.get_json()["source_type"], "audio_transcript")

        # .eml Role 3 email parsing
        eml_bytes = (
            b"From: scam@example.xyz\r\n"
            b"Subject: URGENT: Update KYC\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"Your bank account will be blocked. Click http://bit.ly/kyc-now\r\n"
        )
        r_eml = self.client.post(
            "/analyze",
            data={"file": (io.BytesIO(eml_bytes), "alert.eml")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_eml.status_code, 200)
        eml_json = r_eml.get_json()
        self.assertEqual(eml_json["source_type"], "email")
        self.assertEqual(eml_json["classification"]["threat_category"], "phishing")
        self.assertTrue(eml_json["raw_evidence"]["metadata"].get("role3_connected"))

        # .exe rejected
        r_exe = self.client.post(
            "/analyze",
            data={"file": (io.BytesIO(b"MZ"), "evil.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_exe.status_code, 400)

        # Temp folder cleaned up
        leftover = os.listdir(config.UPLOAD_FOLDER) if os.path.exists(config.UPLOAD_FOLDER) else []
        self.assertEqual(leftover, [])


class TestBatchAndGuardrails(unittest.TestCase):
    def setUp(self):
        self.client = app_module.app.test_client()

    def test_batch_endpoint_and_duplicates(self):
        r = self.client.post(
            "/analyze/batch",
            json={
                "items": [
                    {"text": "Update kyc at http://bit.ly/a", "source_type": "sms"},
                    {"text": "Update kyc at http://bit.ly/a", "source_type": "sms"},
                    {"text": "Bomb in building", "source_type": "sms"},
                ]
            },
        )
        self.assertEqual(r.status_code, 200)
        d = r.get_json()
        self.assertEqual(d["total_items"], 3)
        self.assertEqual(d["summary"]["repeated_items_count"], 2)
        self.assertEqual(d["summary"]["critical_count"], 1)

    def test_low_confidence_critical_guardrail(self):
        with patch(
            "services.classifier_service.classify_threat",
            return_value={
                "threat_category": "bomb_threats",
                "confidence_score": 0.20,
                "explanation": "Probably a harmless prank",
                "recommended_response": "Ignore.",
                "matched_keywords": ["bomb"],
                "role2_connected": True,
            },
        ):
            out = pipeline.run_analysis_pipeline(text="maybe a bomb", source_type="sms")
        self.assertEqual(out["classification"]["severity_code"], "P0")
        self.assertTrue(out["guardrails"]["critical_alert"])
        self.assertIn("112", out["classification"]["recommended_response"])

    def test_adversarial_suite_no_crashes_and_fast(self):
        cases = get_adversarial_cases()
        self.assertGreaterEqual(len(cases), 20)

        start = time.perf_counter()
        for case in cases:
            r = self.client.post("/analyze", json={"text": case["input_text"], "source_type": "sms"})
            self.assertEqual(r.status_code, 200)
            data = r.get_json()
            ok, probs = schemas.validate_response(data)
            self.assertTrue(ok, f"{case['case_id']} invalid schema: {probs}")

            if case["attack_type"] == "critical_threat_edge_case":
                self.assertEqual(data["classification"]["severity_code"], "P0", case["case_id"])
                self.assertTrue(data["guardrails"]["critical_alert"], case["case_id"])

            if case["case_id"] in ("URL-01", "URL-02", "URL-03"):
                self.assertEqual(data["classification"]["threat_category"], "phishing", case["case_id"])

        avg_ms = ((time.perf_counter() - start) / len(cases)) * 1000
        self.assertLess(avg_ms, 200.0, f"Average latency too high: {avg_ms:.2f} ms")

    def test_per_step_fallback_when_one_service_fails(self):
        with patch(
            "services.url_anomaly_service.check_urls_and_anomalies",
            side_effect=RuntimeError("Simulated URL checker timeout"),
        ):
            out = pipeline.run_analysis_pipeline(
                text="There is a bomb planted in the building.",
                source_type="sms",
            )
        ok, probs = schemas.validate_response(out)
        self.assertTrue(ok, probs)
        self.assertEqual(out["classification"]["threat_category"], "bomb_threats")
        self.assertEqual(out["classification"]["severity_code"], "P0")
        self.assertFalse(out["raw_evidence"]["metadata"]["role5_connected"])
        self.assertTrue(any("url_signal_fallback" in w for w in out["raw_evidence"]["metadata"]["step_warnings"]))


if __name__ == "__main__":
    unittest.main()
