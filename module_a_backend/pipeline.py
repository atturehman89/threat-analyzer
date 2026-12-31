"""
pipeline.py - Orchestrator for Module A analysis pipeline.

Runs the three service adapters in order:
  1. extractor_service    (Role 3 plug-in point; safe pass-through for now)
  2. url_anomaly_service  (Role 5: module_a_signals)
  3. classifier_service   (Role 2: module_a_nlp)

Always returns a standardized JSON dict created by schemas.build_response().
Wrapped in try...except so a helper crash never causes a 500 server crash.
"""

import config
import schemas
from services import classifier_service, extractor_service, url_anomaly_service


def run_analysis_pipeline(text="", file=None, source_type=None, metadata=None):
    """
    Execute the full analysis pipeline for a single message or upload.
    """
    safe_metadata = dict(metadata) if isinstance(metadata, dict) else {}

    try:
        # 1. Extract content & metadata (Role 3 plug-in point)
        extracted = extractor_service.extract_content(
            text=text,
            file=file,
            source_type=source_type,
            metadata=safe_metadata,
        )
        resolved_source = extracted["source_type"]
        original_text = extracted["original_text"]
        clean_text = extracted["extracted_text"]
        merged_metadata = extracted["metadata"]
        extraction_notes = extracted.get("extraction_notes", [])
        if extraction_notes:
            merged_metadata["extraction_notes"] = extraction_notes

        # 2. Check URLs & repeated/burst patterns (Role 5)
        sender_id = merged_metadata.get("sender_id")
        signals = url_anomaly_service.check_urls_and_anomalies(
            clean_text, sender_id=sender_id
        )
        extracted_urls = signals["extracted_urls"]
        url_flags = signals["url_flags"]
        anomaly_flags = signals["anomaly_flags"]
        merged_metadata["url_risk_level"] = signals["url_risk_level"]
        merged_metadata["role5_connected"] = signals["role5_connected"]

        # 3. Classify threat & generate explanation (Role 2)
        if clean_text:
            classification = classifier_service.classify_threat(
                clean_text=clean_text,
                urls=extracted_urls,
                url_flags=url_flags,
                source_type=resolved_source,
            )
            merged_metadata["role2_connected"] = classification["role2_connected"]
            if classification.get("backend_used"):
                merged_metadata["classifier_backend"] = classification["backend_used"]
        else:
            # e.g., image/audio uploaded while Role 3 OCR/transcription is not connected yet
            note_text = " ".join(extraction_notes) if extraction_notes else "No readable text available yet."
            classification = {
                "threat_category": config.DEFAULT_CATEGORY,
                "confidence_score": 0.0,
                "explanation": note_text,
                "recommended_response": "",
                "matched_keywords": [],
            }
            merged_metadata["role2_connected"] = False

        # 3b. Cross-signal boost: if Role 2 sees unknown_threat but Role 5 flagged a risky URL
        if (
            classification["threat_category"] == config.DEFAULT_CATEGORY
            and signals["url_risk_level"] in ("medium", "high")
            and url_flags
        ):
            classification["threat_category"] = "phishing"
            classification["confidence_score"] = max(float(classification["confidence_score"] or 0.0), 0.65)
            classification["explanation"] = (
                "Suspicious link indicators were detected by the URL checker: "
                + "; ".join(url_flags)
            )
            merged_metadata["url_signal_override"] = True

        # 4. Critical Threat Guardrail (double-check even at low confidence)
        category = classification["threat_category"]
        if category in config.CRITICAL_CATEGORIES:
            explanation = (classification["explanation"] or "").strip()
            low_exp = explanation.lower()
            if not explanation or any(bad in low_exp for bad in ("fake", "harmless", "safe to ignore", "prank")):
                explanation = (
                    "Potential critical physical threat detected. Never treat a bomb or "
                    "death threat as fake or harmless based on an AI score. Call 112 immediately."
                )
            classification["explanation"] = explanation
            rec = (classification["recommended_response"] or "").strip()
            if "112" not in rec:
                classification["recommended_response"] = (
                    "Treat as a real emergency. Do not ignore it. Call 112 immediately. " + rec
                ).strip()
            merged_metadata["critical_guardrail_applied"] = True

        # 5. Build standardized response (schemas enforces P0 critical-threat guardrail)
        return schemas.build_response(
            source_type=resolved_source,
            original_text=original_text,
            extracted_text=clean_text,
            extracted_urls=extracted_urls,
            metadata=merged_metadata,
            threat_category=classification["threat_category"],
            confidence_score=classification["confidence_score"],
            explanation=classification["explanation"],
            recommended_response=classification["recommended_response"],
            matched_keywords=classification["matched_keywords"],
            url_flags=url_flags,
            anomaly_flags=anomaly_flags,
        )

    except Exception as exc:
        return schemas.build_error_response(
            error_message=f"{config.ERROR_PIPELINE_FAILED} ({type(exc).__name__})",
            source_type=source_type,
            original_text=text or "",
            metadata=safe_metadata,
        )
