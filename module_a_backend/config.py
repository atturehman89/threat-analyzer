"""
config.py - central settings for Module A (Backend & API).

Everything fixed lives here: threat categories, severity rules,
safety disclaimers, upload limits and server settings.
Other files import from here instead of hard-coding values.
"""

import os

# ---------------------------------------------------------------
# 1. Basic server settings
# ---------------------------------------------------------------
MODULE_NAME = "Module A"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

HOST = "127.0.0.1"
PORT = 5000
DEBUG = True  # set to False before the final demo

# Max number of messages accepted by POST /analyze/batch
MAX_BATCH_ITEMS = 50

# Max characters of text we will analyze (protects against huge inputs)
MAX_TEXT_LENGTH = 20000

# ---------------------------------------------------------------
# 2. The 10 threat categories (exact names, do not rename)
# ---------------------------------------------------------------
THREAT_CATEGORIES = [
    "bomb_threats",
    "death_threats",
    "extortion",
    "phishing",
    "financial_fraud",
    "malware",
    "harassment",
    "hoax_misinformation",
    "account_compromise",
    "unknown_threat",
]

# Fallback used whenever something goes wrong or nothing matches
DEFAULT_CATEGORY = "unknown_threat"

# ---------------------------------------------------------------
# 3. Severity levels and default mapping
# ---------------------------------------------------------------
SEVERITY_LEVELS = {
    "P0": "Critical",
    "P1": "High",
    "P2": "Medium",
    "P3": "Low",
}

# Default severity per category (before confidence/clue adjustment)
DEFAULT_SEVERITY = {
    "bomb_threats": "P0",
    "death_threats": "P0",
    "extortion": "P1",
    "phishing": "P1",
    "financial_fraud": "P1",
    "malware": "P1",
    "account_compromise": "P1",
    "harassment": "P2",
    "hoax_misinformation": "P2",
    "unknown_threat": "P3",
}

# SAFETY RULE: these are never downgraded and never called "safe" or
# "fake", no matter how low the confidence score is.
CRITICAL_CATEGORIES = ["bomb_threats", "death_threats"]

# Confidence (0.0 - 1.0) below which non-critical severity drops one level
LOW_CONFIDENCE_THRESHOLD = 0.60

# Lower the severity by one step: P1 -> P2, P2 -> P3 (P0 and P3 stay)
_DOWNGRADE_STEP = {"P0": "P0", "P1": "P2", "P2": "P3", "P3": "P3"}


def get_severity(category, confidence=1.0):
    """
    Return the severity code (P0..P3) for a category.

    - Critical categories (bomb/death threats) always stay P0,
      even at very low confidence.
    - Other categories drop one level when confidence is low.
    - Unknown category names fall back to the unknown_threat severity.
    """
    base = DEFAULT_SEVERITY.get(category, DEFAULT_SEVERITY[DEFAULT_CATEGORY])

    if category in CRITICAL_CATEGORIES:
        return "P0"

    try:
        confidence = float(confidence)
    except (TypeError, ValueError):
        confidence = 0.0

    if confidence < LOW_CONFIDENCE_THRESHOLD:
        return _DOWNGRADE_STEP[base]
    return base


def get_severity_label(code):
    """Turn 'P0' into 'Critical', etc. Unknown codes return 'Low'."""
    return SEVERITY_LEVELS.get(code, "Low")


# ---------------------------------------------------------------
# 4. Source types accepted / reported by the API
# ---------------------------------------------------------------
SOURCE_TYPES = [
    "sms",
    "email",
    "whatsapp",
    "url",
    "image_ocr",
    "audio_transcript",
    "unknown",
]
DEFAULT_SOURCE_TYPE = "unknown"

# ---------------------------------------------------------------
# 5. Mandatory safety disclaimers (added to every response)
# ---------------------------------------------------------------
DISCLAIMERS = [
    "An AI confidence score is an estimate, not real-world proof.",
    "Unverified threats are never confirmed as fake. Treat every "
    "threat seriously until verified by the authorities.",
    "For emergency threats in India, call 112.",
    "For financial cyber fraud in India, call 1930 or report at "
    "cybercrime.gov.in.",
]

# ---------------------------------------------------------------
# 6. File upload rules
# ---------------------------------------------------------------
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".wav", ".mp3", ".txt", ".eml"}

MAX_FILE_SIZE_MB = 10
MAX_CONTENT_LENGTH = MAX_FILE_SIZE_MB * 1024 * 1024  # bytes, used by Flask

# Temporary folder for uploads (deleted after processing)
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")


def is_allowed_file(filename):
    """True if the filename has an allowed extension."""
    if not filename:
        return False
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS


# ---------------------------------------------------------------
# 7. Error messages used by the API
# ---------------------------------------------------------------
ERROR_EMPTY_REQUEST = "No input received. Send text or upload a file."
ERROR_INVALID_FILE = "File type not allowed. Allowed types: " + ", ".join(
    sorted(ALLOWED_EXTENSIONS)
)
ERROR_FILE_TOO_LARGE = f"File is too large. Maximum size is {MAX_FILE_SIZE_MB} MB."
ERROR_PIPELINE_FAILED = (
    "Analysis could not be completed. Result marked as unknown_threat. "
    "Please treat the message with caution."
)