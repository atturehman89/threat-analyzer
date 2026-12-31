"""
extractor.py - Main entry point for Role 3 (Screenshot, Voice Note & Text Extractor).

Exposes:
    extract_communication(text=None, file_info=None, source_type=None, metadata=None) -> dict
"""

import os
from typing import Any, Dict, List, Optional

from .audio_transcriber import transcribe_audio
from .ocr_reader import extract_text_from_image
from .text_parsers import (
    parse_chat_export,
    parse_email_or_eml,
    parse_sms_or_text,
    safe_inspect_attachment,
)

IMAGE_EXTS = {".png", ".jpg", ".jpeg"}
AUDIO_EXTS = {".wav", ".mp3"}


def extract_communication(
    text: Optional[str] = None,
    file_info: Optional[Dict[str, Any]] = None,
    source_type: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Combine text and/or uploaded file content into one clean, standardized dict
    for Role 1's pipeline.py, keeping raw evidence separate from AI conclusions.
    """
    safe_meta = dict(metadata) if isinstance(metadata, dict) else {}
    raw_text = (text or "").strip()
    notes: List[str] = []
    extracted_parts: List[str] = []

    if raw_text:
        if source_type == "whatsapp":
            chat_res = parse_chat_export(raw_text)
            extracted_parts.append(chat_res["cleaned_text"])
            safe_meta.update(chat_res["metadata"])
        else:
            sms_res = parse_sms_or_text(raw_text)
            extracted_parts.append(sms_res["cleaned_text"])

    resolved_source = source_type or "unknown"
    ocr_text = ""
    audio_text = ""

    if isinstance(file_info, dict) and file_info.get("original_filename"):
        filename = file_info["original_filename"]
        ext = (file_info.get("extension") or os.path.splitext(filename)[1]).lower()
        file_path = file_info.get("path")
        file_bytes = file_info.get("bytes")
        target = file_bytes if file_bytes is not None else (file_path or "")

        inspect = safe_inspect_attachment(filename, file_info.get("size_bytes"))
        safe_meta["uploaded_filename"] = inspect["filename"]
        safe_meta["uploaded_extension"] = inspect["extension"]
        if inspect["size_bytes"] is not None:
            safe_meta["file_size_bytes"] = inspect["size_bytes"]

        if inspect["is_risky"]:
            notes.append(inspect["warning"])
        elif ext in IMAGE_EXTS:
            resolved_source = source_type or "image_ocr"
            ocr_res = extract_text_from_image(target)
            ocr_text = ocr_res["extracted_text"]
            safe_meta["ocr_engine"] = ocr_res["engine"]
            safe_meta["ocr_confidence"] = ocr_res["ocr_confidence"]
            notes.extend(ocr_res["notes"])
            if ocr_text:
                extracted_parts.append(ocr_text)
        elif ext in AUDIO_EXTS:
            resolved_source = source_type or "audio_transcript"
            aud_res = transcribe_audio(target)
            audio_text = aud_res["transcript_text"]
            safe_meta["audio_status"] = aud_res["status"]
            if aud_res["duration_seconds"] is not None:
                safe_meta["audio_duration_seconds"] = aud_res["duration_seconds"]
            notes.extend(aud_res["notes"])
            if audio_text:
                extracted_parts.append(audio_text)
        elif ext == ".eml":
            resolved_source = source_type or "email"
            raw_eml: Any = b""
            if file_bytes is not None:
                raw_eml = file_bytes
            elif file_path and os.path.exists(file_path):
                with open(file_path, "rb") as fh:
                    raw_eml = fh.read()
            eml_res = parse_email_or_eml(raw_eml)
            safe_meta.update(eml_res["metadata"])
            notes.extend(eml_res["notes"])
            if eml_res["cleaned_text"]:
                extracted_parts.append(eml_res["cleaned_text"])
            else:
                notes.append("Email file contained no readable plain-text body.")
        elif ext == ".txt":
            resolved_source = source_type or "sms"
            txt_body = ""
            if file_bytes is not None:
                txt_body = bytes(file_bytes).decode("utf-8", errors="replace").strip()
            elif file_path and os.path.exists(file_path):
                with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
                    txt_body = fh.read(20000).strip()
            if txt_body:
                if " - " in txt_body and ":" in txt_body:
                    chat_res = parse_chat_export(txt_body)
                    safe_meta.update(chat_res["metadata"])
                    extracted_parts.append(chat_res["cleaned_text"])
                else:
                    extracted_parts.append(txt_body)
            else:
                notes.append("The attached text file appears to be empty.")
        else:
            notes.append(f"Unsupported file extension '{ext}'.")

    combined_text = "\n".join(p for p in extracted_parts if p).strip()

    if resolved_source == "unknown" and combined_text:
        low = combined_text.lower()
        if "http://" in low or "https://" in low or "www." in low:
            resolved_source = "url"

    return {
        "source_type": resolved_source,
        "combined_text": combined_text,
        "raw_evidence": {
            "original_text": raw_text,
            "extracted_ocr_text": ocr_text,
            "extracted_audio_text": audio_text,
            "file_metadata": safe_meta,
        },
        "extraction_notes": notes,
    }
