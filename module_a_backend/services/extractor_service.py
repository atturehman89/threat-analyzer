"""
services/extractor_service.py - Integration point for Role 3.

Role 3 (Screenshot & Voice Note Extractor) has NOT delivered code yet.
Do NOT build OCR or audio transcription here.

When Role 3 delivers `module_a_extractor/` with:
    extract_communication(text=None, file_info=None, source_type=None, metadata=None) -> dict
plug it into `extract_content()` below.

Day 4 behavior:
  - Accepts `file_info` dict created safely in app.py (temp path deleted in finally block).
  - Never executes uploaded files.
  - Records file metadata + plain-language note when OCR/audio is pending Role 3.
  - For plain `.txt` files only, reads UTF-8 text safely so text uploads work immediately.
"""

import os

import config


def extract_content(text="", file=None, source_type=None, metadata=None):
    """
    Standard interface expected by pipeline.py.

    `file` may be None, a Werkzeug FileStorage (for backwards compatibility),
    or a `file_info` dict: {path, original_filename, safe_filename, size_bytes, extension}.
    """
    safe_metadata = dict(metadata) if isinstance(metadata, dict) else {}
    raw_text = (text or "").strip()
    extracted_text = raw_text
    notes = []

    resolved_source = source_type or "unknown"

    file_info = None
    if isinstance(file, dict) and file.get("original_filename"):
        file_info = file
    elif file is not None and getattr(file, "filename", ""):
        orig = os.path.basename(file.filename)
        file_info = {
            "path": None,
            "original_filename": orig,
            "safe_filename": orig,
            "size_bytes": None,
            "extension": os.path.splitext(orig)[1].lower(),
        }

    if file_info:
        filename = file_info["original_filename"]
        ext = file_info["extension"]
        safe_metadata["uploaded_filename"] = filename
        safe_metadata["uploaded_extension"] = ext
        if file_info.get("size_bytes") is not None:
            safe_metadata["file_size_bytes"] = file_info["size_bytes"]

        # Plug-in boundary for Role 3
        safe_metadata["role3_status"] = "pending_integration"

        if ext in {".png", ".jpg", ".jpeg"}:
            resolved_source = source_type or "image_ocr"
            notes.append(
                "Photo received safely. Reading text inside photos (Role 3) is not connected yet."
            )
        elif ext in {".wav", ".mp3"}:
            resolved_source = source_type or "audio_transcript"
            notes.append(
                "Voice note received safely. Turning voice into text (Role 3) is not connected yet."
            )
        elif ext == ".txt" and file_info.get("path") and os.path.exists(file_info["path"]):
            resolved_source = source_type or "sms"
            try:
                with open(file_info["path"], "r", encoding="utf-8", errors="replace") as fh:
                    file_text = fh.read(config.MAX_TEXT_LENGTH).strip()
                if file_text:
                    extracted_text = (raw_text + "\n" + file_text).strip() if raw_text else file_text
                    safe_metadata["role3_status"] = "basic_text_read_pending_role3"
                else:
                    notes.append("The text file you attached appears to be empty.")
            except OSError:
                notes.append("Could not read the attached text file.")
        elif ext == ".eml":
            resolved_source = source_type or "email"
            notes.append(
                "Email file received safely. Full email parsing (Role 3) is not connected yet."
            )

    if resolved_source == "unknown" and extracted_text:
        low = extracted_text.lower()
        if "http://" in low or "https://" in low or "www." in low:
            resolved_source = "url"

    return {
        "source_type": resolved_source,
        "original_text": raw_text,
        "extracted_text": extracted_text,
        "metadata": safe_metadata,
        "extraction_notes": notes,
    }
