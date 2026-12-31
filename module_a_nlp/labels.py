"""
Centralized definition of all ten threat categories and metadata helper functions.
Supports English, Hindi (Devanagari), and Hinglish (Romanized Hindi).
"""

from typing import Dict, Any, List, Optional

SEVERITY_LEVELS = ["critical", "high", "medium", "low", "info"]

THREAT_CATEGORIES: Dict[str, Dict[str, Any]] = {
    "bomb_threats": {
        "category_id": "bomb_threats",
        "display_name": "Bomb Threat / Explosive Warning",
        "description": "Messages indicating possible bomb threats, explosives, detonation, or similar physical destruction.",
        "default_severity": "critical",
        "is_critical_physical_threat": True,
        "english_keywords": [
            "bomb", "explosive", "detonate", "blast", "pipe bomb", "rDX", "improvised explosive device",
            "ied", "plant bomb", "boom in building", "explosion", "blow up", "dynamite", "kamikaze"
        ],
        "hindi_keywords": [
            "बम", "धमाका", "विस्फोट", "आरडीएक्स", "ब्लास्ट", "बम प्लांट", "इमारत उड़ा दूंगा", "विस्फोटक", "उड़ा देंगे"
        ],
        "hinglish_keywords": [
            "bomb", "blast", "dhamaka", "visphot", "imarat uda dunga", "building me bomb",
            "uda denge", "bomb plant kar diya", "blast hoga", "rdx", "uda dunga"
        ],
        "contextual_indicators": [
            "specific location mentioned", "timer or deadline mentioned", "claim of planted explosives"
        ],
        "recommended_action": "IMMEDIATE EMERGENCY ACTION REQUIRED: Do not ignore this warning. Immediately call national emergency services (112 in India) or local police, evacuate the immediate area if necessary, and do not touch suspicious packages."
    },

    "death_threats": {
        "category_id": "death_threats",
        "display_name": "Death Threat / Violence Warning",
        "description": "Messages containing threats of killing, murder, serious physical harm, or violent assault.",
        "default_severity": "critical",
        "is_critical_physical_threat": True,
        "english_keywords": [
            "kill you", "murder", "death threat", "assassinate", "behead", "slaughter",
            "stab you", "shoot you", "put a bullet", "break your legs", "end your life",
            "hunt you down", "die today", "eliminate you"
        ],
        "hindi_keywords": [
            "जान से मार दूंगा", "हत्या", "मार डालूंगा", "गोली मार दूंगा", "तेरा खून", "काट डालूंगा",
            "जिंदा नहीं छोडूंगा", "खत्म कर दूंगा", "मर्डर"
        ],
        "hinglish_keywords": [
            "jaan se maar dunga", "maar dalunga", "goli maar dunga", "tera khoon kar dunga",
            "zinda nahi chhodunga", "khatam kar dunga", "murder kar dunga", "slaughter kar dunga",
            "tere ghar aake marunga", "tu marega"
        ],
        "contextual_indicators": [
            "direct personal target", "specific violent method mentioned", "unwanted physical tracking"
        ],
        "recommended_action": "CRITICAL THREAT: Report this message immediately to local law enforcement and emergency services (112 in India). Preserve all messages, screenshots, and metadata as legal evidence without confronting the sender."
    },

    "extortion": {
        "category_id": "extortion",
        "display_name": "Extortion / Blackmail",
        "description": "Messages demanding money, cryptocurrency, property, or favor through threats, coercion, or blackmail.",
        "default_severity": "high",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "extortion", "blackmail", "ransom", "pay me or else", "leak your photos", "photo leak",
            "private video", "expose you", "nude photos", "send bitcoin", "pay crypto",
            "demanding money", "transfer money or I will post", "compromised photos"
        ],
        "hindi_keywords": [
            "ब्लैकमेल", "रंगदारी", "प्राइवेट वीडियो वायरल", "पैसे दो वरना", "फोटो लीक",
            "व्हायरल कर दूंगा", "वायरल कर दूंगा", "फिरौती", "इज्जत नीलाम",
            "आपत्तिजनक तस्वीरें", "आपत्तिजनक फोटो", "वीडियो वायरल", "तस्वीरें वायरल"
        ],
        "hinglish_keywords": [
            "blackmail", "private video viral", "photo leak kar dunga", "paise do varna",
            "viral kar dunga", "firoti", "bitcoin bhejo", "nude photo leak", "expose kar dunga",
            "paise nahi diye toh"
        ],
        "contextual_indicators": [
            "demand for non-traceable payment", "threat to send to contacts", "strict short deadline"
        ],
        "recommended_action": "Do not pay or comply with blackmail demands. Secure all your accounts, block the sender, preserve message logs and media as evidence, and report to national cybercrime portal (cybercrime.gov.in or helpline 1930 in India)."
    },

    "phishing": {
        "category_id": "phishing",
        "display_name": "Phishing / Credential Theft",
        "description": "Deceptive messages attempting to obtain passwords, OTPs, banking credentials, KYC information, or sensitive identity documents.",
        "default_severity": "high",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "verify your account", "update kyc", "pan card expired", "bank account suspended",
            "enter your otp", "share otp", "otp", "0tp", "click here to unlock", "confirm password", "security alert login",
            "netbanking expired", "aadhaar verification pending", "submit credentials",
            "verify", "kyc", "update k.y.c", "account blocked", "netbanking blocked", "account block",
            "package delivery", "delivery update", "click to update", "invalid address"
        ],
        "hindi_keywords": [
            "केवाईसी अपडेट", "ओटीपी शेयर करें", "खाता निलंबित", "पैन कार्ड लिंक", "पासवर्ड अपडेट",
            "बैंक खाता बंद", "अकाउंट वेरीफाई करें"
        ],
        "hinglish_keywords": [
            "kyc update", "otp share karo", "bank account suspend", "pan card link karo",
            "password verify karo", "account block ho gaya", "netbanking expire",
            "click karke unlock karo", "aadhaar link",
            "verify kyc", "k.y.c", "update k.y.c", "account blocked", "netbanking block", "verify ur kyc"
        ],
        "contextual_indicators": [
            "request for sensitive credentials or OTP", "fake urgency", "suspicious web URL link"
        ],
        "recommended_action": "NEVER share your OTP, password, UPI PIN, or bank credentials. Do not click links in suspicious SMS or email messages. Contact your official banking institution directly through official phone numbers."
    },

    "financial_fraud": {
        "category_id": "financial_fraud",
        "display_name": "Financial Fraud & Scams",
        "description": "Messages involving fraudulent UPI transfers, banking scams, fake electricity bill disconnections, lottery scams, and payment manipulation.",
        "default_severity": "high",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "lottery winner", "kbc lottery", "electricity bill unpaid", "power disconnection tonight",
            "receive upi payment", "enter upi pin to get money", "part time job", "telegram task scam",
            "earn 5000 daily", "double your money", "fake refund", "work from home job", "scratch card winner",
            "power cut tonight", "electricity officer",
            "upi pin", "refund", "claim money", "receive money",
            "account will be blocked", "immediate payment", "payment required"
        ],
        "hindi_keywords": [
            "लॉटरी विजेता", "केबीसी लॉटरी", "कौन बनेगा करोड़पति", "बिजली बिल बकाया", "बिजली कट जाएगी", "यूपीआई पिन डालें",
            "पार्ट टाइम जॉब", "घर बैठे कमाई", "पैसे दोगुने", "रिफंड प्राप्त करें",
            "पंजीकरण शुल्क", "राशि प्राप्त", "लॉटरी जीती"
        ],
        "hinglish_keywords": [
            "lottery winner", "kbc lottery", "electricity bill unpaid", "power cut tonight",
            "bijli bill baki hai", "upi pin dalo paise milega", "part time job", "telegram task",
            "ghar baithe kamaye", "paise double", "refund lene ke liye click kare", "scratch card",
            "bijli cut", "bijli bill", "bill nahi bhara", "power cut"
        ],
        "contextual_indicators": [
            "promise of unearned high returns", "request to enter UPI PIN to receive funds", "fake bill disconnection threat"
        ],
        "recommended_action": "Warning: Entering a UPI PIN CREDITS money to someone else, never receives money. Immediately report financial fraud to Cyber Crime Helpline 1930 and register a complaint at cybercrime.gov.in."
    },

    "malware": {
        "category_id": "malware",
        "display_name": "Malware & Dangerous Attachments",
        "description": "Messages urging users to download potentially malicious APK files, risky apps, trojans, ransomware, or dangerous attachments.",
        "default_severity": "high",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "download apk", "install app", "free premium unlocked", "update app file",
            "trojan", "ransomware", "malicious attachment", "click to install",
            "open file.exe", "download invoice.pdf.exe", "challan apk"
        ],
        "hindi_keywords": [
            "एपीके डाउनलोड", "ऐप इंस्टॉल करें", "फाइल डाउनलोड", "चालान एपीके", "मुफ्त प्रीमियम"
        ],
        "hinglish_keywords": [
            "download apk", "install app karo", "free premium apk", "challan.apk",
            "file download karein", "modded apk", "whatsapp blue download"
        ],
        "contextual_indicators": [
            "direct APK link", "executable attachment", "untrusted third-party app source"
        ],
        "recommended_action": "Do NOT download or install APK files from links or unverified sources outside official app stores (Google Play / Apple App Store). Run a trusted mobile or system antivirus scan."
    },

    "harassment": {
        "category_id": "harassment",
        "display_name": "Harassment & Bullying",
        "description": "Abusive, intimidating, offensive, or repeated unwanted communication causing distress.",
        "default_severity": "medium",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "hate you", "you are ugly", "idiot", "loser", "stop ignoring me",
            "stalking", "harass", "bitch", "bastard", "abuse", "creep", "worthless"
        ],
        "hindi_keywords": [
            "गाली", "कुत्ता", "कमीना", "बेवकूफ", "परेशान करना", "अपशब्द", "बदतमीज"
        ],
        "hinglish_keywords": [
            "gaali", "kutta", "kamina", "bewakoof", "pareshan mat kar", "bloody fool",
            "saale", "kamine", "bhadwe", "harass karna"
        ],
        "contextual_indicators": [
            "profanity / derogatory language", "repeated unwanted messages", "obsessive behavior"
        ],
        "recommended_action": "Block the contact on all platforms. Do not respond to provoking messages. Keep screenshots for documentation if reporting to platform moderators or local police."
    },

    "hoax_misinformation": {
        "category_id": "hoax_misinformation",
        "display_name": "Hoax & Misinformation",
        "description": "Potentially misleading, fabricated, or unverified alarming claims, health scares, and mass-forwarded panic messages.",
        "default_severity": "medium",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "forward to 10 people", "government giving free laptop", "virus outbreak panic",
            "child kidnapper warning", "fake news", "miracle cure", "unesco best national anthem",
            "whatsapp turning red", "free recharges for everyone"
        ],
        "hindi_keywords": [
            "१० लोगों को भेजें", "मुफ्त लैपटॉप योजना", "बच्चा चोर गिरोह", "झूठी खबर", "अफवाह",
            "व्हाट्सएप बंद हो जाएगा", "फ्री रीचार्ज"
        ],
        "hinglish_keywords": [
            "forward to 10 people", "10 logon ko bhejo", "free laptop scheme", "bachha chor gang",
            "jhoothi khabar", "whatsapp band ho jayega", "free recharge sabko", "modi ji giving free"
        ],
        "contextual_indicators": [
            "chain letter requirement ('forward to N friends')", "unverified unbelievable offers", "panic-inducing claims"
        ],
        "recommended_action": "Do not forward unverified news or panic messages. Verify claims using official government portals or recognized fact-checking websites (e.g. PIB Fact Check in India)."
    },

    "account_compromise": {
        "category_id": "account_compromise",
        "display_name": "Account Compromise / Unauthorized Access Alert",
        "description": "Messages indicating suspicious login attempts, password changes, or potential account takeover.",
        "default_severity": "medium",
        "is_critical_physical_threat": False,
        "english_keywords": [
            "unauthorized login attempt", "password changed successfully", "signed in from new device",
            "account hacked", "security code request", "suspicious activity detected", "2fa code requested"
        ],
        "hindi_keywords": [
            "अनधिकृत लॉगिन", "पासवर्ड बदल दिया गया", "नए डिवाइस से लॉगिन", "खाता हैक", "सुरक्षा कोड"
        ],
        "hinglish_keywords": [
            "unauthorized login", "password change ho gaya", "new device login detected",
            "account hack ho gaya", "suspicious activity detected", "2fa code"
        ],
        "contextual_indicators": [
            "notification of login from unknown location", "unexpected password reset confirmation"
        ],
        "recommended_action": "Log into your account immediately through official apps or bookmarked websites (not links in the message). Change your password and revoke active sessions on unknown devices."
    },

    "unknown_threat": {
        "category_id": "unknown_threat",
        "display_name": "Unknown / Ambiguous Message",
        "description": "Messages that do not contain sufficient suspicious signals or cannot be reliably classified into another category.",
        "default_severity": "info",
        "is_critical_physical_threat": False,
        "english_keywords": [],
        "hindi_keywords": [],
        "hinglish_keywords": [],
        "contextual_indicators": [],
        "recommended_action": "No specific threat detected. Maintain standard digital safety awareness and do not share personal credentials with unverified contacts."
    }
}


def get_all_categories() -> Dict[str, Dict[str, Any]]:
    """Return dictionary of all 10 threat category definitions."""
    return THREAT_CATEGORIES


def get_category_ids() -> List[str]:
    """Return list of all valid category IDs."""
    return list(THREAT_CATEGORIES.keys())


def get_category(category_id: str) -> Optional[Dict[str, Any]]:
    """Retrieve metadata dict for a specific category ID."""
    return THREAT_CATEGORIES.get(category_id)


def is_critical_category(category_id: str) -> bool:
    """Check if the given category represents a critical physical security threat."""
    cat = get_category(category_id)
    if cat:
        return cat.get("is_critical_physical_threat", False)
    return False
