"""
Primary public entry point for Threat Classification (Role 2).
Exposes `classify_threat(text: str, context: dict | None = None) -> dict`.
"""

import logging
from typing import Dict, Any, Optional, List

from .config.settings import Config
from .labels import get_category, is_critical_category
from .preprocessor import preprocess
from .models.fallback_classifier import RuleBasedClassifier
from .models.zero_shot_classifier import ZeroShotClassifier
from .explainer import build_explanation

logger = logging.getLogger(__name__)

# Cached model backend instances
_rule_classifier = None
_zero_shot_classifier = None


def _normalize_url_flags(url_flags: Any) -> List[str]:
    """Helper to convert url_flags input safely into a list of strings."""
    if url_flags is None:
        return []
    if isinstance(url_flags, str):
        return [url_flags]
    if isinstance(url_flags, (list, set, tuple)):
        return [str(f) for f in url_flags if f is not None]
    return []


def _get_classifier_instance():
    """Retrieve or instantiate appropriate classifier backend."""
    global _rule_classifier, _zero_shot_classifier

    backend_type = Config.BACKEND_TYPE.lower()

    if backend_type == "rule_based":
        if _rule_classifier is None:
            _rule_classifier = RuleBasedClassifier()
        return _rule_classifier
    else:
        # Default or 'auto' or 'zero_shot': Use ZeroShotClassifier with fallback
        if _zero_shot_classifier is None:
            _zero_shot_classifier = ZeroShotClassifier()
        return _zero_shot_classifier


def classify_threat(text: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    Main public API function for Role 1 and external consumers.

    Parameters:
        text (str): Incoming text message to analyze.
        context (dict, optional): Optional metadata including:
            - source_type: 'sms' | 'email' | 'whatsapp' | 'ocr' | 'audio'
            - url_flags: list of suspicious URL risk flags from Role 5
            - sender_metadata: dict of sender info
            - extracted_text_source: details from Role 3 (OCR/Audio transcription)

    Returns:
        dict: Standardized structured classification result.
    """
    safe_context = context if isinstance(context, dict) else {}
    raw_text = "" if text is None else str(text)

    url_flags = _normalize_url_flags(safe_context.get("url_flags"))

    # Step 1: Preprocess input text while preserving raw_text
    preprocessed = preprocess(raw_text)
    cleaned_text = preprocessed["cleaned_text"]

    # Handle empty or whitespace-only inputs safely
    if not cleaned_text:
        return {
            "raw_text": raw_text,
            "cleaned_text": "",
            "category_id": "unknown_threat",
            "display_name": "Unknown / Ambiguous Message",
            "confidence": 0.0,
            "severity": "info",
            "is_critical_threat": False,
            "evidence": {
                "trigger_words": [],
                "urgency_indicators": [],
                "obfuscation_indicators": [],
                "suspicious_link_indicators": [],
                "contextual_clues": ["Input text was empty or contained only whitespace."]
            },
            "explanation": "No text content was provided for analysis.",
            "recommended_action": "Provide valid message text to perform threat assessment.",
            "safety_disclaimer": Config.SAFETY_DISCLAIMER,
            "metadata": {
                "backend_used": "input_validator",
                "is_obfuscated": False,
                "obfuscation_types": [],
                "urgency_detected": False,
                "prompt_injection_detected": False,
                "source_type": str(safe_context.get("source_type", "unknown")),
                "context_url_flags": url_flags
            }
        }

    # Step 2: Run classification model backend
    classifier = _get_classifier_instance()
    pred_result = classifier.predict(
        text=cleaned_text,
        preprocessed_info=preprocessed,
        context=safe_context
    )

    category_id = pred_result["primary_category"]
    confidence = round(float(pred_result["confidence"]), 3)
    backend_used = pred_result["backend_used"]
    matched_kws = pred_result.get("matched_keywords", {}).get(category_id, [])

    # Step 3: Critical Threat Safety Check & Severity Calculation
    cat_info = get_category(category_id)
    is_critical = is_critical_category(category_id)

    if is_critical:
        # Mandatory safety rule: Never downgrade bomb or death threats
        severity = "critical"
        # Ensure confidence reflects at least a baseline alert if patterns exist
        if confidence < 0.20:
            confidence = 0.25
    else:
        if category_id == "unknown_threat" or confidence < Config.CONFIDENCE_THRESHOLD:
            severity = "info"
        else:
            severity = cat_info["default_severity"] if cat_info else "medium"

    # Step 4: Build evidence extraction and plain-language explanation
    explanation_block = build_explanation(
        text=cleaned_text,
        category_id=category_id,
        confidence=confidence,
        url_flags=url_flags,
        matched_keywords=matched_kws,
        urgency_triggers=preprocessed["urgency_triggers"],
        obfuscation_types=preprocessed["obfuscation_types"],
        context=safe_context
    )

    display_name = cat_info["display_name"] if cat_info else "Unknown Threat"

    # Step 5: Construct structured standardized output
    return {
        "raw_text": raw_text,
        "cleaned_text": cleaned_text,
        "category_id": category_id,
        "display_name": display_name,
        "confidence": confidence,
        "severity": severity,
        "is_critical_threat": is_critical,
        "evidence": explanation_block["evidence"],
        "explanation": explanation_block["explanation"],
        "recommended_action": explanation_block["recommended_action"],
        "safety_disclaimer": explanation_block["safety_disclaimer"],
        "metadata": {
            "backend_used": backend_used,
            "is_obfuscated": preprocessed["is_obfuscated"],
            "obfuscation_types": preprocessed["obfuscation_types"],
            "urgency_detected": preprocessed["urgency_detected"],
            "prompt_injection_detected": preprocessed["prompt_injection_detected"],
            "source_type": str(safe_context.get("source_type", "unknown")),
            "context_url_flags": url_flags
        }
    }
