// components/ResultCard.js - Plain-language, large-type threat result for older adults.

window.ResultCard = (function () {
  const FRIENDLY_NAMES = {
    bomb_threats: "Possible Bomb Threat",
    death_threats: "Possible Death / Violence Threat",
    extortion: "Blackmail or Money Threat",
    phishing: "Fake Bank / Account Message (Scam)",
    financial_fraud: "Possible Money / Payment Scam",
    malware: "Dangerous App or File",
    harassment: "Rude or Bullying Message",
    hoax_misinformation: "Likely Rumor or Fake News",
    account_compromise: "Possible Account Break-In Warning",
    unknown_threat: "No Clear Danger Found (Stay Careful)"
  };

  function getBadgeInfo(severityCode) {
    if (severityCode === "P0") return { cls: "badge-critical", label: "VERY DANGEROUS — ACT NOW" };
    if (severityCode === "P1") return { cls: "badge-high", label: "HIGH RISK — BE VERY CAREFUL" };
    if (severityCode === "P2") return { cls: "badge-medium", label: "MEDIUM RISK — CHECK FIRST" };
    return { cls: "badge-low", label: "LOW RISK — STILL BE CAREFUL" };
  }

  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }

  function renderEmpty(container) {
    container.innerHTML =
      '<section class="card step-card" aria-labelledby="step3-title">' +
        '<h2 id="step3-title"><span class="step-badge">3</span> Your answer will show up here</h2>' +
        '<p class="helper-text">After you tap the blue <strong>Check This Message</strong> button above, we will explain in simple words if it looks safe or risky.</p>' +
      '</section>';
  }

  function renderMessage(container, msg) {
    container.innerHTML =
      '<section class="card step-card alert-box">' +
        '<h2>Please add a message first</h2>' +
        '<p class="big-text">' + escapeHtml(msg) + '</p>' +
      '</section>';
  }

  function render(container, data) {
    const cls = data.classification || {};
    const sup = data.supporting_evidence || {};
    const guard = data.guardrails || {};

    const friendlyCategory = FRIENDLY_NAMES[cls.threat_category] || "Needs Caution";
    const badge = getBadgeInfo(cls.severity_code);
    const percent = Math.round((Number(cls.confidence_score) || 0) * 100);

    const emergencyBanner = (cls.severity_code === "P0" || guard.critical_alert)
      ? '<div class="emergency-banner" role="alert">' +
          '<strong>EMERGENCY: Please get help right away.</strong><br/>' +
          'Call Police / Emergency: <span class="helpline-num">112</span>' +
        '</div>'
      : (cls.severity_code === "P1"
          ? '<div class="helpline-banner" role="note">' +
              '<strong>Need help with an online scam or blackmail?</strong><br/>' +
              'Call Cyber Helpline: <span class="helpline-num">1930</span> or visit <strong>cybercrime.gov.in</strong>' +
            '</div>'
          : '');

    const clues = [];
    (sup.matched_keywords || []).forEach(function (w) {
      clues.push('Suspicious word found: "' + w + '"');
    });
    (sup.url_flags || []).forEach(function (f) {
      clues.push("Link warning: " + f);
    });
    (sup.anomaly_flags || []).forEach(function (a) {
      clues.push("Unusual pattern: " + a);
    });

    const cluesHtml = clues.length > 0
      ? '<ul class="plain-list">' + clues.map(function (c) { return "<li>" + escapeHtml(c) + "</li>"; }).join("") + "</ul>"
      : '<p class="helper-text">No specific warning words or bad links were spotted.</p>';

    container.innerHTML =
      '<section class="card step-card result-section" aria-labelledby="step3-title">' +
        '<h2 id="step3-title"><span class="step-badge">3</span> What we found <span class="tag-ai">Computer Guess</span></h2>' +
        emergencyBanner +

        '<div class="result-headline">' +
          '<div class="result-category">' + escapeHtml(friendlyCategory) + '</div>' +
          '<span class="badge ' + badge.cls + '">' + escapeHtml(badge.label) + '</span>' +
        '</div>' +

        '<p class="confidence-line">How sure is the checker? <strong>' + percent + '%</strong> <span class="muted">(estimate only — not final proof)</span></p>' +

        '<div class="info-block">' +
          '<h3>Why we think this</h3>' +
          '<p class="big-text">' + escapeHtml(cls.explanation || "") + '</p>' +
        '</div>' +

        '<div class="info-block advice-block">' +
          '<h3>What you should do next</h3>' +
          '<p class="big-text">' + escapeHtml(cls.recommended_response || "") + '</p>' +
        '</div>' +

        '<div class="info-block">' +
          '<h3>Clues we noticed</h3>' +
          cluesHtml +
        '</div>' +

        '<div class="proof-note">' +
          '<strong>Important reminder:</strong> This is a computer warning to help you stay safe. It is <strong>not</strong> final real-world proof. If a message sounds dangerous, never ignore it just because a score looks low.' +
        '</div>' +
      '</section>';
  }

  return { render: render, renderEmpty: renderEmpty, renderMessage: renderMessage };
})();
