"""
Zero-Shot Multilingual NLP Threat Classifier using Hugging Face Transformers.
Provides deep semantic classification with lazy loading, CPU optimization, and automatic fallback.
"""

import logging
from typing import Dict, Any, Optional, List
from ..labels import THREAT_CATEGORIES, get_category_ids
from .model_interface import BaseThreatClassifier
from .fallback_classifier import RuleBasedClassifier
from ..config.settings import Config

logger = logging.getLogger(__name__)

# Descriptive hypothesis labels for zero-shot NLI mapping
CATEGORY_CANDIDATE_LABELS = {
    "bomb_threats": "bomb threat, explosives, or detonation warning",
    "death_threats": "threat of murder, killing, or physical violence",
    "extortion": "extortion, blackmail, or demanding money with threats",
    "phishing": "phishing scam, fake KYC, or stealing passwords and OTPs",
    "financial_fraud": "financial fraud, fake lottery, UPI scam, or unpaid bill deception",
    "malware": "malicious APK download, virus, trojan, or dangerous attachment",
    "harassment": "abusive insults, bullying, stalking, or harassment",
    "hoax_misinformation": "fake news, hoax claim, or mass-forwarded alarming rumor",
    "account_compromise": "unauthorized account login or compromised account alert",
    "unknown_threat": "harmless benign conversation, safe greeting, or general question"
}


class ZeroShotClassifier(BaseThreatClassifier):
    """
    Multilingual Zero-Shot Classification Backend with graceful rule-based fallback.
    Uses Hugging Face transformers with low CPU memory optimization.
    """

    def __init__(self, model_name: Optional[str] = None):
        self.model_name = model_name or Config.ZERO_SHOT_MODEL_NAME
        self.fallback = RuleBasedClassifier()
        self.pipeline = None
        self._is_initialized = False
        self._initialization_attempted = False

    def _lazy_init(self) -> bool:
        """Attempt to lazily load the Hugging Face zero-shot pipeline with CPU memory optimization."""
        if self._initialization_attempted:
            return self._is_initialized

        self._initialization_attempted = True
        try:
            from transformers import pipeline, AutoTokenizer, AutoModelForSequenceClassification
            logger.info(f"Initializing Zero-Shot pipeline with model: {self.model_name}")
            tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            model = AutoModelForSequenceClassification.from_pretrained(
                self.model_name,
                low_cpu_mem_usage=True
            )
            self.pipeline = pipeline(
                "zero-shot-classification",
                model=model,
                tokenizer=tokenizer,
                device=-1
            )
            self._is_initialized = True
            logger.info("Zero-Shot pipeline initialized successfully.")
        except Exception as e:
            logger.warning(
                f"Could not initialize transformer pipeline ({e}). "
                "Operating in pure-Python rule-based fallback mode."
            )
            self._is_initialized = False

        return self._is_initialized

    def predict(
        self,
        text: str,
        preprocessed_info: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Classify text using zero-shot inference combined with rule-based verification.
        Falls back to RuleBasedClassifier if transformer model is unavailable.
        """
        # Run rule-based baseline first for exact keywords and rule signals
        rule_result = self.fallback.predict(text, preprocessed_info, context)

        # If zero-shot is disabled or initialization fails, return rule-based result directly
        if Config.BACKEND_TYPE == "rule_based" or not self._lazy_init():
            return rule_result

        # Zero-shot inference
        target_text = preprocessed_info.get("deobfuscated_text", text)
        candidate_labels = list(CATEGORY_CANDIDATE_LABELS.values())
        label_to_cat = {v: k for k, v in CATEGORY_CANDIDATE_LABELS.items()}

        try:
            zs_output = self.pipeline(
                target_text,
                candidate_labels=candidate_labels,
                multi_label=False
            )

            # Map candidate label scores back to category IDs
            zs_scores: Dict[str, float] = {}
            for label, score in zip(zs_output["labels"], zs_output["scores"]):
                cat_id = label_to_cat[label]
                zs_scores[cat_id] = round(float(score), 3)

            # Multi-Signal Calibration: blend NLP semantic score with rule-based pattern score
            combined_scores: Dict[str, float] = {}
            for cat_id in get_category_ids():
                r_score = rule_result["category_scores"].get(cat_id, 0.0)
                z_score = zs_scores.get(cat_id, 0.0)

                # Preserves rule/URL intelligence signals while benefiting from zero-shot NLI semantics
                if r_score >= Config.CONFIDENCE_THRESHOLD:
                    blended = max(r_score, (0.7 * r_score) + (0.3 * z_score))
                elif r_score > 0:
                    blended = max(r_score, (0.5 * r_score) + (0.5 * z_score))
                else:
                    blended = z_score

                combined_scores[cat_id] = round(min(blended, 1.0), 3)

            # Determine primary category from calibrated scores
            sorted_cats = sorted(
                [(k, v) for k, v in combined_scores.items() if k != "unknown_threat"],
                key=lambda x: x[1],
                reverse=True
            )
            top_cat, top_score = sorted_cats[0]

            if top_score < Config.CONFIDENCE_THRESHOLD:
                # Critical threat safeguard: if any bomb/death indicators were detected by rules
                if rule_result["category_scores"].get("bomb_threats", 0) > 0:
                    primary_category = "bomb_threats"
                    confidence = combined_scores.get("bomb_threats", top_score)
                elif rule_result["category_scores"].get("death_threats", 0) > 0:
                    primary_category = "death_threats"
                    confidence = combined_scores.get("death_threats", top_score)
                else:
                    primary_category = "unknown_threat"
                    confidence = top_score
            else:
                primary_category = top_cat
                confidence = top_score

            return {
                "category_scores": combined_scores,
                "matched_keywords": rule_result["matched_keywords"],
                "primary_category": primary_category,
                "confidence": confidence,
                "backend_used": "zero_shot_hybrid"
            }

        except Exception as e:
            logger.warning(f"Error during zero-shot inference: {e}. Falling back to rule-based engine.")
            return rule_result
