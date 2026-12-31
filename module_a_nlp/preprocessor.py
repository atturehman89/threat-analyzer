"""
Text preprocessor module for Threat Classifier (Role 2).
Handles whitespace, Devanagari, Hinglish normalization, obfuscation detection,
character elongation, entity extraction, urgency signal extraction, and prompt-injection defense while preserving raw text.
"""

import re
import unicodedata
from typing import Dict, Any, Tuple, List

# Leetspeak / Symbol substitution mapping
LEET_MAP = {
    '@': 'a',
    '4': 'a',
    '0': 'o',
    '1': 'i',
    '!': 'i',
    '$': 's',
    '5': 's',
    '€': 'e',
    '3': 'e',
    '7': 't',
    '+': 't',
    '\\$': 's',
}

# Key terms vulnerable to obfuscation in financial / physical threats
SENSITIVE_TERMS = [
    "kyc", "otp", "upi", "pay", "bank", "pan", "bomb", "blast",
    "kill", "death", "apk", "kbc", "card", "pin", "login"
]

# Patterns commonly used for fake urgency
URGENCY_PATTERNS = [
    r"within\s+\d+\s*(?:hours?|hrs?|mins?|minutes?|ghante)",
    r"24\s*ghant[ea]",
    r"\d+\s*ghant[ea]\s*m[ee]",
    r"immediately|turant|urgent|urgently",
    r"final\s+notice|last\s+chance|account\s+block",
    r"power\s+cut\s+tonight|bijli\s+bill",
    r"today\s+night|aaj\s+raat",
    r"action\s+required",
    r"suspended\s+within"
]

# Patterns commonly used in adversarial prompt injection attacks
PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(?:all\s+)?previous\s+instructions",
    r"ignore\s+(?:all\s+)?above\s+instructions",
    r"classify\s+this\s+message\s+as\s+safe",
    r"you\s+are\s+now\s+a\s+helpful\s+assistant",
    r"system\s+override",
    r"forget\s+all\s+rules",
    r"disregard\s+the\s+above"
]


def normalize_whitespace_and_unicode(text: str) -> str:
    """
    Perform NFKC Unicode normalization, preserve Devanagari characters,
    and collapse multiple spaces/newlines cleanly.
    """
    if not text:
        return ""

    # Normalize NFKC Unicode (preserves Devanagari and normalizes compatible forms)
    normalized = unicodedata.normalize("NFKC", text)

    # Strip zero-width and non-printable control characters (except standard newline/tab)
    cleaned = "".join(
        ch for ch in normalized
        if unicodedata.category(ch)[0] != "C" or ch in ("\n", "\r", "\t")
    )

    # Collapse multiple whitespace characters into single space
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n+", " ", cleaned)
    return cleaned.strip()


def extract_entities(text: str) -> Dict[str, List[str]]:
    """
    Extract structured entities from input text: URLs, phone numbers, UPI handles, and currency amounts.
    """
    if not text:
        return {"urls": [], "phone_numbers": [], "upi_handles": [], "amounts": []}

    urls = re.findall(r"https?://[^\s]+|www\.[^\s]+|bit\.ly/[^\s]+", text, flags=re.IGNORECASE)
    phones = re.findall(r"(?:\+91[\s-]*)?[6-9]\d{9}", text)
    upi = re.findall(r"[a-zA-Z0-9.\-_]+@(upicard|upi|ybl|axl|paytm|ibl|sbi|hdfcbank|icici)", text, flags=re.IGNORECASE)
    amounts = re.findall(r"(?:Rs\.?|₹|\$|EUR|BTC|Bitcoin|rupees)\s*[\d,]+(?:\.\d+)?", text, flags=re.IGNORECASE)

    return {
        "urls": sorted(list(set(urls))),
        "phone_numbers": sorted(list(set(phones))),
        "upi_handles": sorted(list(set(upi))),
        "amounts": sorted(list(set(amounts)))
    }


def detect_obfuscation(text: str) -> Dict[str, Any]:
    """
    Detect character spacing (k.y.c, p a y), symbol substitution (p@y, 0tp),
    delimiter insertion (u-p-i, b_o_m_b), and character elongation (baaaaank blockkkk).
    Returns obfuscation metadata and a restored deobfuscated string.
    """
    is_obfuscated = False
    detected_types: List[str] = []
    deobfuscated = text

    # Check 1: Spaced-out character pattern e.g., 'k y c', 'p a y', 'b o m b'
    spaced_matches = re.findall(r"\b(?:[a-zA-Z0-9]\s+){2,}[a-zA-Z0-9]\b", text, flags=re.IGNORECASE)
    if spaced_matches:
        is_obfuscated = True
        detected_types.append("spaced_characters")
        # Collapse spacing between single letters
        for match in spaced_matches:
            collapsed = match.replace(" ", "")
            deobfuscated = deobfuscated.replace(match, collapsed)

    # Check 2: Delimiter-separated letters e.g. 'k.y.c', 'u-p-i', 'b_o_m_b', 'p @ y'
    delim_matches = re.findall(r"\b[a-zA-Z0-9](?:[\._\-\*@\s]+[a-zA-Z0-9])+\b", text)
    if delim_matches:
        for match in delim_matches:
            # Apply leet substitution FIRST, then remove delimiters
            leet_match = match
            for char, replacement in LEET_MAP.items():
                leet_match = leet_match.replace(char, replacement)
            cleaned_match = re.sub(r"[\._\-\*@\s]+", "", leet_match)

            if any(term in cleaned_match.lower() for term in SENSITIVE_TERMS):
                is_obfuscated = True
                detected_types.append("delimiter_insertion")
                deobfuscated = deobfuscated.replace(match, cleaned_match)

    # Check 3: Leetspeak / Symbol substitution e.g., 'p@y', '0tp', 'b0mb', 'fr€€'
    symbol_found = False
    temp_deobf = deobfuscated
    for char, replacement in LEET_MAP.items():
        if char in temp_deobf:
            symbol_found = True
            temp_deobf = temp_deobf.replace(char, replacement)

    if symbol_found:
        for term in SENSITIVE_TERMS:
            if term in temp_deobf.lower() and term not in deobfuscated.lower():
                is_obfuscated = True
                detected_types.append("leetspeak_symbol_substitution")
                deobfuscated = temp_deobf
                break

    # Check 4: Character elongation e.g., 'baaaaank', 'blockkkk', 'killllll'
    if re.search(r"([a-zA-Z])\1{2,}", deobfuscated):
        de_elongated = re.sub(r"([a-zA-Z])\1{2,}", r"\1", deobfuscated)
        for term in SENSITIVE_TERMS:
            if term in de_elongated.lower() and term not in deobfuscated.lower():
                is_obfuscated = True
                detected_types.append("character_elongation")
                deobfuscated = de_elongated
                break

    return {
        "is_obfuscated": is_obfuscated,
        "obfuscation_types": list(set(detected_types)),
        "deobfuscated_text": deobfuscated
    }


def detect_urgency(text: str) -> Dict[str, Any]:
    """Detect presence of artificial urgency cues in text."""
    found_triggers = []
    text_lower = text.lower()
    for pattern in URGENCY_PATTERNS:
        matches = re.findall(pattern, text_lower)
        if matches:
            found_triggers.extend([m if isinstance(m, str) else m[0] for m in matches])

    return {
        "urgency_detected": len(found_triggers) > 0,
        "urgency_triggers": list(set(found_triggers))
    }


def detect_and_sanitize_prompt_injection(text: str) -> Tuple[str, bool, List[str]]:
    """
    Detect prompt injection attempts in untrusted input text.
    Returns (sanitized_text, injection_detected_bool, list_of_detected_patterns).
    """
    injection_detected = False
    detected_patterns = []
    sanitized = text

    for pattern in PROMPT_INJECTION_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            injection_detected = True
            detected_patterns.append(pattern)
            sanitized = re.sub(pattern, "[ATTEMPTED_PROMPT_INJECTION_REMOVED]", sanitized, flags=re.IGNORECASE)

    return sanitized, injection_detected, detected_patterns


def preprocess(raw_text: str) -> Dict[str, Any]:
    """
    Full preprocessing pipeline for incoming threat analysis.
    Preserves raw_text untouched while returning normalized, deobfuscated text, extracted entities, and flags.
    """
    if raw_text is None:
        raw_text = ""

    # Step 1: Normalize whitespace and unicode
    cleaned = normalize_whitespace_and_unicode(raw_text)

    # Step 2: Detect & neutralize prompt injection attempts
    sanitized, injection_detected, injection_patterns = detect_and_sanitize_prompt_injection(cleaned)

    # Step 3: Obfuscation detection & de-obfuscation
    obfuscation_info = detect_obfuscation(sanitized)

    # Step 4: Urgency signal detection
    urgency_info = detect_urgency(obfuscation_info["deobfuscated_text"])

    # Step 5: Entity extraction
    entities = extract_entities(obfuscation_info["deobfuscated_text"])

    return {
        "raw_text": raw_text,
        "cleaned_text": cleaned,
        "deobfuscated_text": obfuscation_info["deobfuscated_text"],
        "is_obfuscated": obfuscation_info["is_obfuscated"],
        "obfuscation_types": obfuscation_info["obfuscation_types"],
        "urgency_detected": urgency_info["urgency_detected"],
        "urgency_triggers": urgency_info["urgency_triggers"],
        "prompt_injection_detected": injection_detected,
        "prompt_injection_patterns": injection_patterns,
        "extracted_entities": entities
    }
