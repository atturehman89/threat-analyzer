"""
Pure-Python Rule-Based & Pattern-Matching Classifier Engine.
Serves as the high-speed offline fallback and rule-verification engine.
"""

import re
from typing import Dict, Any, Optional, List
from ..labels import THREAT_CATEGORIES, get_category_ids
from .model_interface import BaseThreatClassifier
from ..config.settings import Config


class RuleBasedClassifier(BaseThreatClassifier):
    """
    Multilingual Rule-Based Threat Classifier supporting English, Hindi, and Hinglish.
    """

    def __init__(self):
        self.categories = THREAT_CATEGORIES

    def predict(
        self,
        text: str,
        preprocessed_info: Dict[str, Any],
        context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Evaluate text against keyword, phrase, and pattern rules.
        """
        target_text = preprocessed_info.get("deobfuscated_text", text)
        text_lower = target_text.lower()

        scores: Dict[str, float] = {cat_id: 0.0 for cat_id in get_category_ids()}
        matched_keywords: Dict[str, List[str]] = {cat_id: [] for cat_id in get_category_ids()}

        is_obfuscated = preprocessed_info.get("is_obfuscated", False)
        urgency_detected = preprocessed_info.get("urgency_detected", False)
        url_flags = (context or {}).get("url_flags", [])

        # Evaluate each threat category
        for cat_id, cat_info in self.categories.items():
            if cat_id == "unknown_threat":
                continue

            score = 0.0
            hits = []

            # 1. Match English, Hindi, and Hinglish keywords/phrases
            all_keywords = (
                cat_info.get("english_keywords", []) +
                cat_info.get("hindi_keywords", []) +
                cat_info.get("hinglish_keywords", [])
            )

            for kw in all_keywords:
                kw_lower = kw.lower()
                # Check phrase vs single word match
                if " " in kw_lower:
                    # Phrase match anywhere in text
                    if kw_lower in text_lower:
                        score += 0.40
                        hits.append(kw)
                else:
                    # Single word: match either exact word boundary or substring
                    pattern = r"\b" + re.escape(kw_lower) + r"\b"
                    if re.search(pattern, text_lower) or kw_lower in text_lower:
                        score += 0.30  # slightly higher for direct term hit
                        hits.append(kw)

            # Deduplicate hit terms
            matched_keywords[cat_id] = list(set(hits))

            # 2. Category-specific signal boosts
            hit_count = len(matched_keywords[cat_id])

            if hit_count > 0:
                # Multiple hit scaling
                score += min(hit_count * 0.10, 0.30)

                # Obfuscation boost for high-risk categories
                if is_obfuscated and cat_id in ["phishing", "financial_fraud", "extortion", "bomb_threats", "death_threats"]:
                    score += 0.15

                # Urgency signal boost
                if urgency_detected and cat_id in ["phishing", "financial_fraud", "extortion", "account_compromise"]:
                    score += 0.15

            # 3. Context & URL Signal integration (Role 5 context integration)
            if url_flags:
                if cat_id == "phishing" and any(flag in url_flags for flag in ["suspicious_domain", "ip_address_url", "credential_harvesting"]):
                    score += 0.35
                    hits.append("suspicious_url_context")
                elif cat_id == "malware" and any(flag in url_flags for flag in ["apk_download", "executable_attachment", "malicious_file"]):
                    score += 0.40
                    hits.append("malicious_download_context")
                elif cat_id == "financial_fraud" and any(flag in url_flags for flag in ["payment_gateway_spoof", "fake_upi_link"]):
                    score += 0.35
                    hits.append("fake_payment_url_context")

            # Clamp category score between 0.0 and 1.0
            scores[cat_id] = round(min(score, 1.0), 3)

        # Determine primary category and confidence
        sorted_cats = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        top_cat, top_score = sorted_cats[0]

        # Apply confidence threshold
        if top_score < Config.CONFIDENCE_THRESHOLD:
            # Check if critical physical threat indicators exist before falling back to unknown_threat
            if scores.get("bomb_threats", 0) > 0:
                primary_category = "bomb_threats"
                confidence = scores["bomb_threats"]
            elif scores.get("death_threats", 0) > 0:
                primary_category = "death_threats"
                confidence = scores["death_threats"]
            else:
                primary_category = "unknown_threat"
                confidence = top_score
        else:
            primary_category = top_cat
            confidence = top_score

        return {
            "category_scores": scores,
            "matched_keywords": matched_keywords,
            "primary_category": primary_category,
            "confidence": confidence,
            "backend_used": "rule_based"
        }
