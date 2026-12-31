"""
Explainer & Evidence Extraction Module for Threat Classifier (Role 2).
Generates evidence summaries, plain-language 1-2 sentence explanations,
safety disclaimers, and category-specific recommended action steps.
"""

import re
from typing import Dict, Any, List, Optional
from .labels import get_category, is_critical_category
from .config.settings import Config

# Specific keyword/pattern dictionary for precise non-invented evidence extraction (EN, HI, Hinglish)
EVIDENCE_PATTERNS = {
    "threatening_language": [
        r"bomb", r"blast", r"explosive", r"detonate", r"rDX", r"ied", r"dhamaka", r"visphot",
        r"kill", r"murder", r"shoot", r"stab", r"slaughter", r"jaan se maar", r"goli",
        r"khatam kar", r"zinda nahi", r"khoon", r"जान से मार", r"मार दूंगा", r"गोली", r"हत्या",
        r"विस्फोट", r"धमाका", r"बम"
    ],
    "payment_demands": [
        r"pay\s+\d+", r"send\s+bitcoin", r"pay\s+crypto", r"paise\s+do", r"transfer\s+money",
        r"pay me", r"firoti", r"ransom", r"demand\s+money", r"bitcoin\s+bhejo", r"paise\s+nahi\s+diye",
        r"पैसे दो", r"रंगदारी", r"फिरौती", r"पैसे दो वरना"
    ],
    "urgency": [
        r"within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?|ghante)", r"24\s*ghant[ea]",
        r"immediately", r"turant", r"urgent", r"power\s+cut\s+tonight", r"aaj\s+raat",
        r"last\s+chance", r"final\s+notice", r"तुरंत", r"२४ घंटे", r"24 घंटे", r"बिजली कट", r"आज रात"
    ],
    "suspicious_links": [
        r"https?://[^\s]+", r"www\.[^\s]+", r"bit\.ly/[^\s]+"
    ],
    "kyc_requests": [
        r"kyc", r"k\.y\.c", r"update\s+kyc", r"verify\s+kyc", r"pan\s+card", r"aadhaar",
        r"netbanking", r"account\s+block", r"sim\s+block", r"केवाईसी", r"पैन कार्ड", r"खाता बंद", r"खाता निलंबित"
    ],
    "otp_pin_password_requests": [
        r"otp", r"0tp", r"upi\s+pin", r"enter\s+pin", r"share\s+otp", r"password",
        r"security\s+code", r"2fa", r"ओटीपी", r"यूपीआई पिन", r"पासवर्ड"
    ],
    "extortion_demands": [
        r"blackmail", r"private\s+video", r"photo\s+leak", r"nude", r"viral\s+kar",
        r"expose\s+you", r"compromised\s+photo", r"ब्लैकमेल", r"प्राइवेट वीडियो", r"फोटो लीक", r"वायरल कर"
    ],
    "malware_download_instructions": [
        r"download\s+apk", r"install\s+app", r"challan\.apk", r"challan\s+apk",
        r"modded\s+apk", r"open\s+file", r"click\s+to\s+install", r"एपीके", r"ऐप इंस्टॉल", r"चालान"
    ]
}


def extract_evidence(
    text: str,
    matched_keywords: Optional[List[str]] = None,
    urgency_triggers: Optional[List[str]] = None,
    obfuscation_types: Optional[List[str]] = None,
    url_flags: Optional[List[str]] = None
) -> Dict[str, Any]:
    """
    Extract factual, non-hallucinated evidence observed directly in the input text or context.
    Strictly avoids inventing evidence not present in text or metadata.
    """
    raw_text = text or ""
    text_lower = raw_text.lower()

    extracted_phrases: Dict[str, List[str]] = {
        "threatening_language": [],
        "payment_demands": [],
        "urgency": [],
        "suspicious_links": [],
        "kyc_requests": [],
        "otp_pin_password_requests": [],
        "extortion_demands": [],
        "malware_download_instructions": []
    }

    # Extract exact matching text phrases using defined patterns
    for category_key, patterns in EVIDENCE_PATTERNS.items():
        matches = []
        for pat in patterns:
            found = re.findall(pat, text_lower)
            if found:
                matches.extend(found if isinstance(found[0], str) else [m[0] for m in found])
        extracted_phrases[category_key] = sorted(list(set(matches)))

    # Include external url_flags if present
    if url_flags:
        for flag in url_flags:
            extracted_phrases["suspicious_links"].append(f"role5_flag:{flag}")
        extracted_phrases["suspicious_links"] = sorted(list(set(extracted_phrases["suspicious_links"])))

    # Build standardized evidence summary block
    trigger_words = list(set((matched_keywords or []) + [
        w for group in extracted_phrases.values() for w in group if not w.startswith("role5_flag:")
    ]))

    urgency_indicators = list(set((urgency_triggers or []) + extracted_phrases["urgency"]))
    suspicious_links = list(set((url_flags or []) + extracted_phrases["suspicious_links"]))

    contextual_clues: List[str] = []
    if urgency_indicators:
        contextual_clues.append("Artificial time-pressure or urgency detected.")
    if obfuscation_types:
        contextual_clues.append("Attempted character/symbol obfuscation detected.")
    if url_flags:
        contextual_clues.append(f"External link risk signals present: {', '.join(url_flags)}.")
    if extracted_phrases["otp_pin_password_requests"]:
        contextual_clues.append("Request for credential, OTP, or PIN present.")
    if extracted_phrases["kyc_requests"]:
        contextual_clues.append("KYC or identity document verification requested.")

    return {
        "trigger_words": sorted(trigger_words),
        "urgency_indicators": sorted(urgency_indicators),
        "obfuscation_indicators": sorted(obfuscation_types or []),
        "suspicious_link_indicators": sorted(suspicious_links),
        "extracted_phrases": extracted_phrases,
        "contextual_clues": contextual_clues
    }


def generate_plain_explanation(
    category_id: str,
    confidence: float,
    evidence: Dict[str, Any]
) -> str:
    """
    Generate an objective, 1-2 sentence plain-language explanation of why a category was assigned.
    Adheres strictly to safety guidelines without presenting predictions as proven facts.
    """
    cat_info = get_category(category_id)
    display_name = cat_info["display_name"] if cat_info else category_id
    triggers = evidence.get("trigger_words", [])
    trigger_str = f" containing terms such as '{', '.join(triggers[:3])}'" if triggers else ""

    if category_id == "unknown_threat":
        return (
            "The message does not contain known threat patterns or suspicious keywords. "
            "No immediate malicious indicators were identified."
        )

    if category_id == "bomb_threats":
        return (
            f"This message was flagged as a potential Bomb Threat / Explosive Warning due to alarming physical threat language{trigger_str}. "
            "Because life safety is involved, this communication requires immediate precautionary emergency escalation."
        )

    if category_id == "death_threats":
        return (
            f"This message was flagged as a potential Death Threat / Violence Warning due to violent language{trigger_str}. "
            "Because personal safety is involved, this communication requires immediate precautionary reporting to law enforcement."
        )

    if category_id == "financial_fraud":
        return (
            f"The message exhibits signs of financial deception or payment manipulation{trigger_str}. "
            "It appears to be an attempt to solicit unauthorized UPI transfers, fees, or fraudulent payments."
        )

    if category_id == "phishing":
        return (
            f"This communication exhibits phishing characteristics{trigger_str} aimed at eliciting sensitive personal or banking credentials. "
            "Users should not disclose passwords, OTPs, or verification information."
        )

    if category_id == "malware":
        return (
            f"The message references external file or application installations{trigger_str}. "
            "Downloading unverified application files can compromise device security."
        )

    if category_id == "extortion":
        return (
            f"This message includes coercive demands or threats of exposure{trigger_str}. "
            "It exhibits patterns associated with extortion or blackmail soliciting payment or compliance."
        )

    if category_id == "harassment":
        return (
            f"The text contains abusive, derogatory, or intimidating language{trigger_str}. "
            "It has been categorized as potential harassment."
        )

    if category_id == "hoax_misinformation":
        return (
            f"The message exhibits traits of unverified viral rumors or mass-forwarded hoaxes{trigger_str}. "
            "It should be fact-checked against official sources before sharing."
        )

    if category_id == "account_compromise":
        return (
            f"The communication claims an unauthorized access or security alert regarding an account{trigger_str}. "
            "Verify account status directly through official channels rather than links inside the message."
        )

    return f"The communication matches suspicious patterns associated with {display_name}."


def get_recommended_action(
    category_id: str,
    context: Optional[Dict[str, Any]] = None
) -> str:
    """
    Return concrete, actionable safety advice based on category and context.
    Prioritizes emergency helplines (112 for physical threats, 1930 & cybercrime.gov.in for cyber fraud).
    """
    cat_info = get_category(category_id)
    if not cat_info:
        return "Exercise normal caution with unsolicited communications."

    base_action = cat_info.get("recommended_action", "")

    # Emergency physical threat safety prioritization
    if is_critical_category(category_id):
        if Config.EMERGENCY_HELPLINE not in base_action:
            base_action = f"IMMEDIATE SAFETY ACTION REQUIRED: Call emergency services at {Config.EMERGENCY_HELPLINE}. " + base_action
        return base_action

    # Indian cyber fraud / financial scam advisory
    if category_id in ["financial_fraud", "phishing", "extortion"]:
        if Config.CYBER_FRAUD_HELPLINE not in base_action:
            base_action += f" For cyber fraud or blackmail in India, report immediately to Helpline {Config.CYBER_FRAUD_HELPLINE} and file a complaint at {Config.CYBER_FRAUD_PORTAL}."

    return base_action


def build_explanation(
    text: str,
    category: Optional[str] = None,
    confidence: float = 0.0,
    url_flags: Optional[List[str]] = None,
    category_id: Optional[str] = None,
    matched_keywords: Optional[List[str]] = None,
    urgency_triggers: Optional[List[str]] = None,
    obfuscation_types: Optional[List[str]] = None,
    context: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Public entry point for constructing evidence, explanation, recommended action, and safety disclaimer.
    Supports flexible parameter invocation: build_explanation(text, category, confidence, url_flags=None).
    """
    target_cat = category or category_id or "unknown_threat"

    evidence = extract_evidence(
        text=text,
        matched_keywords=matched_keywords,
        urgency_triggers=urgency_triggers,
        obfuscation_types=obfuscation_types,
        url_flags=url_flags
    )

    explanation_text = generate_plain_explanation(
        category_id=target_cat,
        confidence=confidence,
        evidence=evidence
    )

    recommended_action = get_recommended_action(
        category_id=target_cat,
        context=context
    )

    return {
        "evidence": evidence,
        "explanation": explanation_text,
        "recommended_action": recommended_action,
        "safety_disclaimer": Config.SAFETY_DISCLAIMER
    }
