"""
app.py - Flask server for Module A (Day 1 assembled & connected).

Routes:
  GET  /health   -> {"status": "ok", "module": "Module A"}
  POST /analyze  -> standardized JSON report via pipeline.run_analysis_pipeline()
"""

import os
import uuid
from collections import Counter

from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.utils import secure_filename

import config
import pipeline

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
    Returns (text, source_type, metadata, file, error_msg).
    """
    text, source_type, metadata, file = "", None, {}, None

    if request.is_json:
        raw_json = request.get_json(silent=True)
        if raw_json is None:
            return "", None, {}, None, "Invalid JSON format. Please send valid JSON."
        if not isinstance(raw_json, dict):
            return "", None, {}, None, "JSON body must be an object like {\"text\": \"...\"}."
        text = raw_json.get("text") or ""
        source_type = raw_json.get("source_type")
        metadata = raw_json.get("metadata") if isinstance(raw_json.get("metadata"), dict) else {}
    else:
        text = request.form.get("text", "")
        source_type = request.form.get("source_type")
        file = request.files.get("file")

    if not isinstance(text, str):
        text = str(text)
    return text.strip(), source_type, metadata, file, None


# ---------------------------------------------------------------
# Routes
# ---------------------------------------------------------------
@app.get("/")
def index():
    return jsonify({
        "module": config.MODULE_NAME,
        "status": "ok",
        "message": "Threat Analyzer API is running. Use GET /health, POST /analyze, or POST /analyze/batch.",
    })


@app.get("/health")
def health():
    return jsonify({"status": "ok", "module": config.MODULE_NAME})


@app.post("/analyze")
def analyze():
    text, source_type, metadata, file, read_error = _read_request()
    if read_error:
        return _error(read_error, 400)

    has_file = file is not None and file.filename != ""

    # Reject empty requests cleanly
    if not text and not has_file:
        return _error(config.ERROR_EMPTY_REQUEST, 400)

    # Reject unsafe file types (files are never executed)
    if has_file and not config.is_allowed_file(file.filename):
        return _error(config.ERROR_INVALID_FILE, 400)

    if len(text) > config.MAX_TEXT_LENGTH:
        text = text[: config.MAX_TEXT_LENGTH]

    temp_path = None
    file_info = None
    try:
        if has_file:
            os.makedirs(config.UPLOAD_FOLDER, exist_ok=True)
            original_name = os.path.basename(file.filename)
            safe_name = secure_filename(original_name) or "upload"
            temp_path = os.path.join(config.UPLOAD_FOLDER, f"{uuid.uuid4().hex}_{safe_name}")
            file.save(temp_path)
            file_info = {
                "path": temp_path,
                "original_filename": original_name,
                "safe_filename": safe_name,
                "size_bytes": os.path.getsize(temp_path),
                "extension": os.path.splitext(safe_name)[1].lower(),
            }

        response = pipeline.run_analysis_pipeline(
            text=text,
            file=file_info,
            source_type=source_type,
            metadata=metadata,
        )
        return jsonify(response), 200
    finally:
        # Always delete temporary uploaded files so disk space never fills up
        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


@app.post("/analyze/batch")
def analyze_batch():
    """Analyze multiple messages in one request and summarize repeated patterns."""
    if not request.is_json:
        return _error("Batch requests must be sent as JSON with an 'items' list.", 400)

    raw_json = request.get_json(silent=True)
    if not isinstance(raw_json, dict) or not isinstance(raw_json.get("items"), list):
        return _error("JSON body must contain an 'items' list.", 400)

    items = raw_json["items"]
    if len(items) == 0:
        return _error("The 'items' list is empty. Provide at least one message.", 400)

    if len(items) > config.MAX_BATCH_ITEMS:
        return _error(f"Too many items. Maximum allowed per batch is {config.MAX_BATCH_ITEMS}.", 400)

    results = []
    normalized_texts = []
    for item in items:
        if isinstance(item, str):
            text, source_type, metadata = item.strip(), None, {}
        elif isinstance(item, dict):
            raw_text = item.get("text") or ""
            text = (raw_text if isinstance(raw_text, str) else str(raw_text)).strip()
            source_type = item.get("source_type")
            metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        else:
            text, source_type, metadata = "", None, {}

        if len(text) > config.MAX_TEXT_LENGTH:
            text = text[: config.MAX_TEXT_LENGTH]

        normalized_texts.append(text.lower())
        result = pipeline.run_analysis_pipeline(
            text=text,
            file=None,
            source_type=source_type,
            metadata=metadata,
        )
        results.append(result)

    # Factual batch-level duplicate check (never claims two senders are the same person)
    text_counts = Counter(t for t in normalized_texts if t)
    repeated_count = 0
    for idx, norm in enumerate(normalized_texts):
        count = text_counts.get(norm, 0)
        if norm and count >= 2:
            repeated_count += 1
            results[idx]["supporting_evidence"]["anomaly_flags"].append(
                f"Repeated message: {count} identical messages seen in this batch."
            )

    by_category = Counter(r["classification"]["threat_category"] for r in results)
    by_severity = Counter(r["classification"]["severity_code"] for r in results)

    return jsonify({
        "total_items": len(results),
        "summary": {
            "by_category": dict(by_category),
            "by_severity": dict(by_severity),
            "critical_count": by_severity.get("P0", 0),
            "repeated_items_count": repeated_count,
        },
        "results": results,
    }), 200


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
