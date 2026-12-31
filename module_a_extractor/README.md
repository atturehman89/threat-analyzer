# Module A — Screenshot, Voice Note & Text Extractor (Role 3)

Safely extracts readable text and metadata from SMS, emails (`.eml`), WhatsApp chat exports (`.txt`), screenshots (`.png`, `.jpg`), and voice notes (`.wav`, `.mp3`) while keeping raw evidence separate and never executing risky attachments.

## Files
- `extractor.py` — Main entry point `extract_communication(text=None, file_info=None, source_type=None, metadata=None) -> dict`.
- `ocr_reader.py` — `extract_text_from_image()` using `pytesseract` when installed, with a pure-Python PNG/JPEG header check fallback.
- `audio_transcriber.py` — `transcribe_audio()` using `faster-whisper` when installed, plus pure-Python WAV inspection for silent/too-short clips.
- `text_parsers.py` — `parse_sms_or_text()`, `parse_email_or_eml()`, `parse_chat_export()`, and `safe_inspect_attachment()` (flags `.exe`, `.bat`, `.scr`, etc. without executing).
- `sample_inputs/` — Sample `.eml`, WhatsApp export, and SMS `.txt` files.
- `tests/test_extractor.py` — Automated unit tests covering text, `.eml`, WhatsApp exports, silent/short `.wav`, PNG fallback, and risky extensions.

## Running Tests
```powershell
cd module_a_extractor
..\module_a_backend\venv\Scripts\python.exe -m unittest tests/test_extractor.py -v
```

## Known Limitations
- Image OCR (`pytesseract`) and voice transcription (`faster-whisper`) require optional local packages and system binaries (`tesseract`, `ffmpeg`). Without them, `module_a_extractor` validates the file safely and returns a clear fallback note without crashing.
