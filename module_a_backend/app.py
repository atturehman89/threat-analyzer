"""
app.py - Flask server for Module A (Day 1 skeleton).

Routes:
  GET  /health   -> {"status": "ok", "module": "Module A"}
  POST /analyze  -> standard JSON report (DUMMY result on Day 1)

On Day 2 the dummy result is replaced by pipeline.run_analysis_pipeline().
"""

import os

from flask import Flask, jsonify, request
from flask_cors import CORS

import config
import schemas

app = Flask(__name__)
CORS(app)  # lets the frontend webpage call this server without browser errors

app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH  # 10 MB upload cap
app.json.ensure_ascii = False  # keep Hindi / Hinglish readable in JSON


# ---------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------
def _error(message, status=400):
    """Clean JSON error (never an HTML error page)."""
    return jsonify({"error": message, "status": status}), status


def _read_request():
    """
    Read the incoming request (JSON or multipart/form-data).
    Returns (text, source_type, metadata, file) where file may be None.
    """
    text, source_type, metadata, file = "", None, {}, None

    if request.is_json:
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            data = {}
        text = data.get("text") or ""
        source_type = data.get("source_type")
        metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    else:
        text = request.form.get("text", "")
        source_type = request.form.get("source_type")
        file = request.files.get("file")

    if not isinstance(text, str):
        text = str(text)
    return text.strip(), source_type, metadata, file


# ---------------------------------------------------------------
# Routes
# ---------------------------------------------------------------
@app.get("/health")
def health():
    return jsonify({"status": "ok", "module": config.MODULE_NAME})


@app.post("/analyze")
def analyze():
    text, source_type, metadata, file = _read_request()
    has_file = file is not None and file.filename != ""

    # Reject empty requests cleanly
    if not text and not has_file:
        return _error(config.ERROR_EMPTY_REQUEST, 400)

    # Reject unsafe file types (files are not saved or read on Day 1)
    if has_file and not config.is_allowed_file(file.filename):
        return _error(config.ERROR_INVALID_FILE, 400)

    if len(text) > config.MAX_TEXT_LENGTH:
        text = text[: config.MAX_TEXT_LENGTH]

    if has_file:
        metadata = {**metadata, "uploaded_filename": os.path.basename(file.filename)}

    # ---- DUMMY RESULT (Day 1) -- replaced by the real pipeline on Day 2 ----
    response = schemas.build_response(
        source_type=source_type,
        original_text=text,
        extracted_text=text,
        extracted_urls=[],
        metadata=metadata,
        threat_category="unknown_threat",
        confidence_score=0.5,
        explanation="Dummy result: the real analysis pipeline is not connected yet.",
        matched_keywords=[],
        url_flags=[],
        anomaly_flags=[],
    )
    return jsonify(response), 200


# ---------------------------------------------------------------
# JSON error handlers (the API should never return an HTML error page)
# ---------------------------------------------------------------
@app.errorhandler(404)
def not_found(_e):
    return _error("Route not found.", 404)


@app.errorhandler(405)
def method_not_allowed(_e):
    return _error("Method not allowed for this route.", 405)


@app.errorhandler(413)
def too_large(_e):
    return _error(config.ERROR_FILE_TOO_LARGE, 413)


@app.errorhandler(Exception)
def unexpected(_e):
    # Last safety net: never leak a stack trace or crash with a bare 500
    return _error("Unexpected server error. Please try again.", 500)


if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)