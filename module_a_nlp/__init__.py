"""
Module A NLP — Threat Classifier & AI/NLP Helper (Role 2)

A multilingual threat detection and analysis engine for cybersecurity applications.
Supports English, Hindi (Devanagari), and Hinglish (Romanized Hindi).

Public API:
    classify_threat(text: str, context: dict | None = None) -> dict

Example:
    from module_a_nlp.classifier import classify_threat

    result = classify_threat(
        text="Your account has been suspended. Verify your KYC immediately.",
        context={"source_type": "sms", "url_flags": []}
    )
"""

from .classifier import classify_threat

__all__ = ["classify_threat"]
__version__ = "1.0.0"