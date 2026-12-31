// mock_results.js - Sample results matching Role 1's exact schemas.py structure.
// Used on Day 2 to design and test the display. Live Flask API hookup happens on Day 3.

(function () {
  const STANDARD_DISCLAIMERS = [
    "An AI confidence score is an estimate, not real-world proof.",
    "Unverified threats are never confirmed as fake. Treat every threat seriously until verified by the authorities.",
    "For emergency threats in India, call 112.",
    "For financial cyber fraud in India, call 1930 or report at cybercrime.gov.in."
  ];

  const CATEGORY_KEYWORDS = [
    {
      category: "bomb_threats",
      confidence: 0.92,
      severity_code: "P0",
      severity_level: "Critical",
      critical: true,
      keywords: ["bomb", "blast", "explosive", "dhamaka", "बम", "धमाका"],
      explanation: "This message mentions a bomb or explosion. Because safety comes first, please treat this very seriously right away.",
      advice: "Move to a safe place if you are near danger. Do not ignore this message. Call 112 (Police / Emergency) right now."
    },
    {
      category: "death_threats",
      confidence: 0.89,
      severity_code: "P0",
      severity_level: "Critical",
      critical: true,
      keywords: ["kill you", "murder", "death threat", "jaan se maar", "जान से मार"],
      explanation: "This message contains language that threatens serious physical harm.",
      advice: "Do not reply to the sender. Save this message as proof and call 112 (Police / Emergency) right away."
    },
    {
      category: "extortion",
      confidence: 0.84,
      severity_code: "P1",
      severity_level: "High",
      critical: false,
      keywords: ["blackmail", "private video", "paise nahi diye", "viral kar", "ransom", "ब्लैकमेल"],
      explanation: "This message tries to scare you into paying money by threatening to share private videos or photos.",
      advice: "Do NOT pay any money and do NOT reply. Take a photo or screenshot, then call 1930 or report at cybercrime.gov.in."
    },
    {
      category: "phishing",
      confidence: 0.88,
      severity_code: "P1",
      severity_level: "High",
      critical: false,
      keywords: ["kyc", "k.y.c", "otp", "account will be blocked", "verify your account", "password"],
      explanation: "This message looks like a fake bank or account warning trying to steal your secret OTP code or personal details.",
      advice: "Never share your OTP, PIN, or password. Do not click the link. Call your bank directly using the number on the back of your card."
    },
    {
      category: "financial_fraud",
      confidence: 0.85,
      severity_code: "P1",
      severity_level: "High",
      critical: false,
      keywords: ["upi pin", "electricity bill", "power cut", "lottery", "refund", "kbc"],
      explanation: "This message looks like a money scam trying to rush you into sending a payment or entering your UPI PIN.",
      advice: "Remember: you NEVER need to enter your UPI PIN to receive money. If you lost money, call 1930 right away."
    }
  ];

  function extractMockUrls(text) {
    const matches = (text || "").match(/https?:\/\/[^\s<>"']+|www\.[^\s<>"']+/gi) || [];
    return Array.from(new Set(matches.map(function (u) { return u.replace(/[.,!?;:)]+$/, ""); })));
  }

  window.buildMockResult = function buildMockResult(input) {
    const text = (input.text || "").trim();
    const extraUrl = (input.url || "").trim();
    const combinedText = extraUrl && text.indexOf(extraUrl) === -1 ? (text + " " + extraUrl).trim() : text;
    const lower = combinedText.toLowerCase();
    const urls = extractMockUrls(combinedText);

    const urlFlags = [];
    urls.forEach(function (u) {
      const lu = u.toLowerCase();
      if (lu.indexOf("bit.ly") !== -1 || lu.indexOf("tinyurl") !== -1) {
        urlFlags.push(u + ": Uses a shortened link that hides the real website.");
      }
      if (lu.indexOf(".xyz") !== -1 || lu.indexOf(".work") !== -1) {
        urlFlags.push(u + ": Uses an unusual website ending often seen in scams.");
      }
      if (lu.indexOf("paypa1") !== -1) {
        urlFlags.push(u + ": Looks like a fake copy of PayPal.");
      }
    });

    let matchedRule = null;
    let matchedWords = [];
    for (let i = 0; i < CATEGORY_KEYWORDS.length; i++) {
      const rule = CATEGORY_KEYWORDS[i];
      const hits = rule.keywords.filter(function (kw) { return lower.indexOf(kw) !== -1; });
      if (hits.length > 0) {
        matchedRule = rule;
        matchedWords = hits;
        break;
      }
    }

    if (!matchedRule && urlFlags.length > 0) {
      matchedRule = {
        category: "phishing",
        confidence: 0.72,
        severity_code: "P1",
        severity_level: "High",
        critical: false,
        explanation: "This message contains a link that looks suspicious or tries to hide its real website name.",
        advice: "Do NOT click on this link. Check with a family member or the official company website first."
      };
    }

    if (!matchedRule) {
      matchedRule = {
        category: "unknown_threat",
        confidence: 0.35,
        severity_code: "P3",
        severity_level: "Low",
        critical: false,
        explanation: "We did not spot clear warning words in this message, but please still stay careful.",
        advice: "If this message is from someone you do not know, do not click links or share personal details."
      };
    }

    const metadata = {};
    if (input.filename) {
      metadata.uploaded_filename = input.filename;
      metadata.note = "File preview only on Day 2. Full reading of photos/audio comes later.";
    }

    return {
      incident_id: "sample-preview-" + Date.now(),
      timestamp: new Date().toISOString(),
      source_type: input.source_type || "unknown",
      raw_evidence: {
        original_text: text,
        extracted_text: combinedText,
        extracted_urls: urls,
        metadata: metadata
      },
      classification: {
        threat_category: matchedRule.category,
        confidence_score: matchedRule.confidence,
        severity_code: matchedRule.severity_code,
        severity_level: matchedRule.severity_level,
        explanation: matchedRule.explanation,
        recommended_response: matchedRule.advice
      },
      supporting_evidence: {
        matched_keywords: matchedWords,
        url_flags: urlFlags,
        anomaly_flags: []
      },
      guardrails: {
        is_verified_real_world: false,
        critical_alert: matchedRule.critical,
        disclaimers: STANDARD_DISCLAIMERS
      },
      error: null
    };
  };
})();
