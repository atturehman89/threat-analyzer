"""
schemas.py - builds and validates the one standard JSON response.

Every API reply (text, file, batch item, even errors) is made by
build_response(), so the frontend always sees the exact same keys.

Response shape:
{
  "incident_id": "uuid",
  "timestamp": "2026-12-11T10:30:00+00:00",
  "source_type": "sms",
  "raw_evidence":        { original_text, extracted_text, extracted_urls, metadata },
  "classification":      { threat_category, confidence_score, severity_code,
                           severity_level, explanation, recommended_response },
  "supporting_evidence": { matched_keywords, url_flags, anomaly_flags },
  "guardrails":          { is_verified_real_world, critical_alert, disclaimers },
  "error": null
}
"""

import uuid
from datetime import datetime, timezone

import config

# ---------------------------------------------------------------
# Default advice per category (used if the classifier gives none)
# ---------------------------------------------------------------
DEFAULT_RECOMMENDATIONS = {
    "bomb_threats": (
        "Treat as a real emergency. Do not ignore it. Move away from the "
        "area if you are in danger and call 112 immediately."
    ),
    "death_threats": (
        "Treat as serious. Keep the evidence (do not delete), do not reply "
        "to the sender, and report to police on 112."
    ),
    "extortion": (
        "Do not pay or reply. Save screenshots and report to the cyber "
        "crime helpline 1930 or cybercrime.gov.in."
    ),
    "phishing": (
        "Do not click links or share OTP, PIN or passwords. Verify with "
        "the official website or app of the organisation."
    ),
    "financial_fraud": (
        "Do not send money or share UPI PIN/OTP. If money was lost, call "
        "1930 immediately and report at cybercrime.gov.in."
    ),
    "malware": (
        "Do not open the attachment or install the app. Delete it and "
        "run a security scan on your device."
    ),
    "harassment": (
        "Block the sender, keep screenshots as evidence and report to "
        "the platform or cyber cell."
    ),
    "hoax_misinformation": (
        "Do not forward it. Check the claim with trusted news sources or "
        "official fact-checkers before sharing."
    ),
    "account_compromise": (
        "Change your password now, enable two-factor login and check "
        "recent account activity."
    ),
    "unknown_threat": (
        "Could not be classified. Treat with caution, do not click links "
        "or share personal details, and verify the source."
    ),
}


# ---------------------------------------------------------------
# Small helpers that keep values clean and safe
# ---------------------------------------------------------------
def _clean_text(value):
    """Always return a string (never None)."""
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _clean_list(value):
    """Always return a list (never None, never a single string)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _clean_dict(value):
    """Always return a dict (never None)."""
    return dict(value) if isinstance(value, dict) else {}


def _clean_confidence(value):
    """Confidence is a float between 0.0 and 1.0 (bad input -> 0.0)."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return 0.0
    if score != score:  # NaN check
        return 0.0
    return round(max(0.0, min(1.0, score)), 4)


def _clean_category(value):
    """Only the 10 allowed categories are accepted."""
    return value if value in config.THREAT_CATEGORIES else config.DEFAULT_CATEGORY


def _clean_source_type(value):
    """Only the allowed source types are accepted."""
    return value if value in config.SOURCE_TYPES else config.DEFAULT_SOURCE_TYPE


# ---------------------------------------------------------------
# Main builder
# ---------------------------------------------------------------
def build_response(
    source_type=None,
    original_text="",
    extracted_text="",
    extracted_urls=None,
    metadata=None,
    threat_category=None,
    confidence_score=0.0,
    explanation="",
    recommended_response="",
    matched_keywords=None,
    url_flags=None,
    anomaly_flags=None,
    error=None,
):
    """
    Build the standard response. Any argument may be missing or wrong;
    the output keys are always the same.
    """
    category = _clean_category(threat_category)
    confidence = _clean_confidence(confidence_score)

    # Severity comes from config rules (bomb/death threats stay P0)
    severity_code = config.get_severity(category, confidence)

    explanation = _clean_text(explanation).strip()
    if not explanation:
        explanation = "No detailed explanation available."

    recommended = _clean_text(recommended_response).strip()
    if not recommended:
        recommended = DEFAULT_RECOMMENDATIONS[category]

    return {
        "incident_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_type": _clean_source_type(source_type),

        # Raw evidence: what came in. Never mixed with AI conclusions.
        "raw_evidence": {
            "original_text": _clean_text(original_text),
            "extracted_text": _clean_text(extracted_text),
            "extracted_urls": _clean_list(extracted_urls),
            "metadata": _clean_dict(metadata),
        },

        # AI conclusions: what the system thinks.
        "classification": {
            "threat_category": category,
            "confidence_score": confidence,
            "severity_code": severity_code,
            "severity_level": config.get_severity_label(severity_code),
            "explanation": explanation,
            "recommended_response": recommended,
        },

        # Clues that led to the conclusion.
        "supporting_evidence": {
            "matched_keywords": _clean_list(matched_keywords),
            "url_flags": _clean_list(url_flags),
            "anomaly_flags": _clean_list(anomaly_flags),
        },

        # Safety rules that apply to every response.
        "guardrails": {
            "is_verified_real_world": False,  # always False
            "critical_alert": category in config.CRITICAL_CATEGORIES,
            "disclaimers": list(config.DISCLAIMERS),
        },

        "error": _clean_text(error) if error else None,
    }


def build_error_response(error_message=None, source_type=None,
                         original_text="", metadata=None):
    """
    Same standard shape for failures: category unknown_threat plus an
    error note. Used when something crashes so the API never returns a 500.
    """
    return build_response(
        source_type=source_type,
        original_text=original_text,
        metadata=metadata,
        threat_category="unknown_threat",
        confidence_score=0.0,
        explanation=config.ERROR_PIPELINE_FAILED,
        error=error_message or config.ERROR_PIPELINE_FAILED,
    )


# ---------------------------------------------------------------
# Validation (used by tests and as a final safety check)
# ---------------------------------------------------------------
REQUIRED_TOP_KEYS = [
    "incident_id", "timestamp", "source_type", "raw_evidence",
    "classification", "supporting_evidence", "guardrails", "error",
]
REQUIRED_NESTED_KEYS = {
    "raw_evidence": ["original_text", "extracted_text",
                     "extracted_urls", "metadata"],
    "classification": ["threat_category", "confidence_score", "severity_code",
                       "severity_level", "explanation",
                       "recommended_response"],
    "supporting_evidence": ["matched_keywords", "url_flags", "anomaly_flags"],
    "guardrails": ["is_verified_real_world", "critical_alert", "disclaimers"],
}


def validate_response(response):
    """
    Check a response has every required key and obeys the safety rules.
    Returns (True, []) if fine, otherwise (False, [list of problems]).
    """
    problems = []

    if not isinstance(response, dict):
        return False, ["Response is not a dictionary."]

    for key in REQUIRED_TOP_KEYS:
        if key not in response:
            problems.append(f"Missing key: {key}")

    for parent, children in REQUIRED_NESTED_KEYS.items():
        section = response.get(parent)
        if not isinstance(section, dict):
            problems.append(f"{parent} is missing or not an object")
            continue
        for child in children:
            if child not in section:
                problems.append(f"Missing key: {parent}.{child}")

    guard = response.get("guardrails", {})
    if isinstance(guard, dict):
        if guard.get("is_verified_real_world") is not False:
            problems.append("is_verified_real_world must always be False")
        if not guard.get("disclaimers"):
            problems.append("disclaimers must not be empty")

    cls = response.get("classification", {})
    if isinstance(cls, dict):
        if cls.get("threat_category") not in config.THREAT_CATEGORIES:
            problems.append("threat_category is not one of the 10 categories")
        if (cls.get("threat_category") in config.CRITICAL_CATEGORIES
                and cls.get("severity_code") != "P0"):
            problems.append("critical threats must stay P0")

    return (len(problems) == 0), problems