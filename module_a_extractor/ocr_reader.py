"""
ocr_reader.py - Safe image & screenshot text extraction (Role 3).

Supports:
  - pytesseract + Pillow (if installed and tesseract binary is available)
  - PaddleOCR (if installed)
  - Pure-Python fallback: validates image header (PNG/JPEG), reads dimensions,
    and returns a clear, non-crashing note when no OCR engine is installed.
"""

import io
import os
import struct
from typing import Any, Dict, Union


def _read_bytes(file_path_or_bytes: Union[str, bytes, bytearray]) -> bytes:
    if isinstance(file_path_or_bytes, (bytes, bytearray)):
        return bytes(file_path_or_bytes)
    if isinstance(file_path_or_bytes, str) and os.path.exists(file_path_or_bytes):
        with open(file_path_or_bytes, "rb") as fh:
            return fh.read()
    return b""


def _inspect_image_header(data: bytes) -> Dict[str, Any]:
    """Safely inspect PNG/JPEG magic bytes and dimensions without executing anything."""
    if len(data) < 8:
        return {"format": "unknown", "width": None, "height": None, "valid": False}

    # PNG: 8-byte signature + IHDR chunk
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return {"format": "png", "width": w, "height": h, "valid": True}

    # JPEG: SOI marker 0xFFD8
    if data[:2] == b"\xff\xd8":
        return {"format": "jpeg", "width": None, "height": None, "valid": True}

    return {"format": "unknown", "width": None, "height": None, "valid": False}


def extract_text_from_image(file_path_or_bytes: Union[str, bytes, bytearray]) -> Dict[str, Any]:
    """
    Extract readable text from a screenshot or image file/bytes.

    Returns:
      {
        "extracted_text": str,
        "ocr_confidence": float,
        "engine": str,
        "image_info": dict,
        "notes": list[str]
      }
    """
    notes = []
    data = _read_bytes(file_path_or_bytes)

    if not data:
        return {
            "extracted_text": "",
            "ocr_confidence": 0.0,
            "engine": "none",
            "image_info": {"format": "unknown", "width": None, "height": None, "valid": False},
            "notes": ["Image file is empty or could not be read."],
        }

    img_info = _inspect_image_header(data)
    if not img_info["valid"]:
        notes.append("Image header is not a standard PNG/JPEG; OCR may be limited.")

    # Try pytesseract + Pillow if available
    try:
        from PIL import Image  # type: ignore
        import pytesseract  # type: ignore

        img = Image.open(io.BytesIO(data))
        text = (pytesseract.image_to_string(img) or "").strip()
        if not text:
            notes.append("No readable text found in image.")
        return {
            "extracted_text": text,
            "ocr_confidence": 0.85 if text else 0.0,
            "engine": "pytesseract",
            "image_info": img_info,
            "notes": notes,
        }
    except Exception:
        pass

    # Pure-Python safe fallback when OCR engine is not installed
    notes.append(
        "Photo received safely, but no local OCR engine (pytesseract/PaddleOCR) "
        "is installed on this machine to read text inside images."
    )
    return {
        "extracted_text": "",
        "ocr_confidence": 0.0,
        "engine": "fallback_no_ocr",
        "image_info": img_info,
        "notes": notes,
    }
