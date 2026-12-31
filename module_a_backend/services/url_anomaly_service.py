"""
services/url_anomaly_service.py - Adapter for Role 5 (module_a_signals).

Connects Role 5's existing url_checker.py and anomaly_detector.py as-is
without modifying or rebuilding her code.

Note on Role 5 verification:
  - url_checker.py (extract_urls, analyze_urls): complete and passing tests.
  - anomaly_detector.py (detect_anomalies): currently detects repeated URLs
    and URL bursts within a single message only (no sender_id/history yet).
"""

import os
import re
import sys

# Fallback regex if Role 5's module is ever unavailable
_FALLBACK_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
_FALLBACK_SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "shorturl.at")

# Ensure threat-analyzer/module_a_signals is importable
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_SIGNALS_DIR = os.path.join(_PROJECT_ROOT, "module_a_signals")
if _SIGNALS_DIR not in sys.path:
    sys.path.insert(0, _SIGNALS_DIR)

try:
    from url_checker import analyze_urls  # noqa: E402
    from anomaly_detector import detect_anomalies  # noqa: E402
    _ROLE5_AVAILABLE = True
except Exception as _import_err:  # pragma: no cover
    analyze_urls = None
    detect_anomalies = None
    _ROLE5_AVAILABLE = False
    _ROLE5_IMPORT_ERROR = str(_import_err)


def check_urls_and_anomalies(text, sender_id=None):
    """
    Run Role 5's URL checker and anomaly detector on the given text.

    Returns a normalized dict ready for pipeline.py and classifier_service.py:
      - extracted_urls (list[str])
      - url_flags (list[str])
      - url_risk_level (str)
      - anomaly_flags (list[str])
      - role5_connected (bool)
    """
    if not text:
        return {
            "extracted_urls": [],
            "url_flags": [],
            "url_risk_level": "none",
            "anomaly_flags": [],
            "role5_connected": _ROLE5_AVAILABLE,
        }

    if not _ROLE5_AVAILABLE:
        urls = list(dict.fromkeys(u.rstrip(".,!?;:)]}") for u in _FALLBACK_URL_PATTERN.findall(text)))
        flags = [f"{u}: Uses a URL shortener (fallback check)" for u in urls if any(s in u.lower() for s in _FALLBACK_SHORTENERS)]
        return {
            "extracted_urls": urls,
            "url_flags": flags,
            "url_risk_level": "medium" if flags else ("low" if urls else "none"),
            "anomaly_flags": [],
            "role5_connected": False,
        }

    url_result = analyze_urls(text)
    extracted_urls = url_result.get("extracted_urls", [])

    # Flatten per-URL heuristic flags into concise strings
    url_flags = []
    for detail in url_result.get("url_details", []):
        for flag in detail.get("flags", []):
            entry = f"{detail.get('url', '')}: {flag}" if detail.get("url") else flag
            if entry not in url_flags:
                url_flags.append(entry)

    # Role 5's upgraded detect_anomalies supports sender_id + history
    anomaly_result = detect_anomalies(text, sender_id=sender_id)
    anomaly_flags = []
    for item in anomaly_result.get("anomalies", []):
        atype = item.get("type", "Anomaly")
        reason = item.get("reason", "")
        count = item.get("count")
        summary = f"{atype} (count={count}): {reason}" if count is not None else f"{atype}: {reason}"
        anomaly_flags.append(summary)

    return {
        "extracted_urls": extracted_urls,
        "url_flags": url_flags,
        "url_risk_level": url_result.get("url_risk_level", "none"),
        "anomaly_flags": anomaly_flags,
        "role5_connected": True,
    }
