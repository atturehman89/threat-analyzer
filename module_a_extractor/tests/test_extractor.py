"""
tests/test_extractor.py - Unit tests for Role 3 (module_a_extractor).
"""

import io
import os
import struct
import sys
import unittest
import wave

_EXTRACTOR_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_PROJECT_ROOT = os.path.abspath(os.path.join(_EXTRACTOR_DIR, ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from module_a_extractor.audio_transcriber import transcribe_audio  # noqa: E402
from module_a_extractor.extractor import extract_communication  # noqa: E402
from module_a_extractor.ocr_reader import extract_text_from_image  # noqa: E402
from module_a_extractor.text_parsers import (  # noqa: E402
    parse_chat_export,
    parse_email_or_eml,
    safe_inspect_attachment,
)


def _make_silent_wav(duration_sec=1.0, rate=8000):
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        wf.writeframes(b"\x00\x00" * int(duration_sec * rate))
    return buf.getvalue()


class TestRole3Extractor(unittest.TestCase):
    def test_eml_parsing(self):
        eml_path = os.path.join(_EXTRACTOR_DIR, "sample_inputs", "sample_phishing.eml")
        out = extract_communication(
            file_info={"path": eml_path, "original_filename": "sample_phishing.eml", "extension": ".eml"}
        )
        self.assertEqual(out["source_type"], "email")
        self.assertIn("SBI", out["combined_text"])
        self.assertEqual(out["raw_evidence"]["file_metadata"]["email_subject"], "URGENT: Your SBI KYC is expired - Update Now")

    def test_whatsapp_chat_export(self):
        chat_path = os.path.join(_EXTRACTOR_DIR, "sample_inputs", "sample_whatsapp_chat.txt")
        out = extract_communication(
            file_info={"path": chat_path, "original_filename": "sample_whatsapp_chat.txt", "extension": ".txt"}
        )
        self.assertIn("private video", out["combined_text"])
        self.assertEqual(out["raw_evidence"]["file_metadata"]["message_count"], 2)

    def test_risky_attachment_never_executed(self):
        info = safe_inspect_attachment("invoice.pdf.exe", 1024)
        self.assertTrue(info["is_risky"])
        out = extract_communication(
            file_info={"original_filename": "invoice.pdf.exe", "extension": ".exe", "size_bytes": 1024}
        )
        self.assertTrue(any("Dangerous attachment" in n for n in out["extraction_notes"]))

    def test_silent_and_short_wav_handling(self):
        short_res = transcribe_audio(_make_silent_wav(0.1))
        self.assertEqual(short_res["status"], "too_short")
        self.assertTrue(short_res["is_silent_or_unclear"])

        silent_res = transcribe_audio(_make_silent_wav(1.0))
        self.assertEqual(silent_res["status"], "silent")
        self.assertTrue(silent_res["is_silent_or_unclear"])

    def test_png_header_fallback_no_crash(self):
        # Minimal valid PNG IHDR
        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00"
        res = extract_text_from_image(png_bytes)
        self.assertEqual(res["image_info"]["format"], "png")
        self.assertEqual(res["image_info"]["width"], 16)
        self.assertTrue(len(res["notes"]) >= 1)


if __name__ == "__main__":
    unittest.main()
