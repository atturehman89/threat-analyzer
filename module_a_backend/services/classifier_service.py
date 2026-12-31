"""
services/classifier_service.py - Adapter for Role 2 (module_a_nlp).

Connects Role 2's existing classify_threat(text, context=None) as-is
without modifying or rebuilding her code.

By default, uses THREAT_CLASSIFIER_BACKEND=rule_based if not set in the
environment so the server starts fast and works offline without downloading
large transformer models. Set THREAT_CLASSIFIER_BACKEND=auto to enable the
mDeBERTa zero-shot transformer when torch/transformers are installed.
"""

import os
import sys

# Default to fast pure-Python rule backend unless explicitly overridden
os.environ.setdefault("THREAT_CLASSIFIER_BACKEND", "rule_based")

# Ensure threat-analyzer root is importable so `module_a_nlp` resolves
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from module_a_nlp.classifier import classify_threat as _role2_classify  # noqa: E402
    _ROLE2_AVAILABLE = True
except Exception as _import_err:  # pragma: no cover
    _role2_classify = None
    _ROLE2_AVAILABLE = False
    _ROLE2_IMPORT_ERROR = str(_import_err)


def _fallback_keyword_classify(text):
    """Simple safety-net rules used only if Role 2's module cannot be imported."""
    low = (text or "").lower()
    rules = [
        ("bomb_threats", 0.70, ["bomb", "blast", "explosive", "dhamaka"]),
        ("death_threats", 0.70, ["kill you", "murder", "death threat", "jaan se maar"]),
        ("extortion", 0.65, ["blackmail", "ransom", "private video", "paise do"]),
        ("phishing", 0.65, ["kyc", "otp", "account blocked", "verify your account"]),
        ("financial_fraud", 0.65, ["upi pin", "lottery", "electricity bill", "refund"]),
    ]
    for category, score, keywords in rules:
        hits = [kw for kw in keywords if kw in low]
        if hits:
            return {
                "threat_category": category,
                "confidence_score": score,
                "explanation": f"Fallback rule match based on keywords: {', '.join(hits)}.",
                "recommended_response": "",
                "matched_keywords": hits,
                "role2_connected": False,
                "backend_used": "backend_keyword_fallback",
            }
    return {
        "threat_category": "unknown_threat",
        "confidence_score": 0.25,
        "explanation": "Fallback rules found no known threat keywords.",
        "recommended_response": "",
        "matched_keywords": [],
        "role2_connected": False,
        "backend_used": "backend_keyword_fallback",
    }


def classify_threat(clean_text, urls=None, url_flags=None, source_type=None):
    """
    Call Role 2's classifier and map its output to the fields expected
    by pipeline.py / schemas.build_response().
    """
    if not _ROLE2_AVAILABLE:
        return _fallback_keyword_classify(clean_text)

    context = {
        "source_type": source_type or "unknown",
        "url_flags": list(url_flags) if url_flags else [],
    }
    result = _role2_classify(clean_text, context=context)

    evidence = result.get("evidence") or {}
    matched_keywords = evidence.get("trigger_words", [])

    return {
        "threat_category": result.get("category_id", "unknown_threat"),
        "confidence_score": result.get("confidence", 0.0),
        "explanation": result.get("explanation", ""),
        "recommended_response": result.get("recommended_action", ""),
        "matched_keywords": matched_keywords,
        "role2_connected": True,
        "backend_used": (result.get("metadata") or {}).get("backend_used", "unknown"),
    }
