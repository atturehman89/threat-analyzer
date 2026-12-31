// components/BatchPanel.js - Simple "Check several messages at once" panel for Day 5.

window.BatchPanel = (function () {
  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }

  function badgeClass(code) {
    if (code === "P0") return "badge-critical";
    if (code === "P1") return "badge-high";
    if (code === "P2") return "badge-medium";
    return "badge-low";
  }

  function riskWords(code) {
    if (code === "P0") return "Very Dangerous (Call 112)";
    if (code === "P1") return "High Risk";
    if (code === "P2") return "Medium Risk";
    return "Low Risk";
  }

  function render(container) {
    container.innerHTML =
      '<section class="card step-card">' +
        '<h2>Optional: Check several messages at once</h2>' +
        '<p class="helper-text">Put <strong>one message on each line</strong>. This helps spot repeated scam messages.</p>' +
        '<div class="actions" style="margin-bottom: 12px;">' +
          '<button type="button" id="batch-sample-btn" class="preset-btn">Fill 3 Example Messages</button>' +
        '</div>' +
        '<div class="form-group">' +
          '<label for="batch-input">Messages (one per line)</label>' +
          '<textarea id="batch-input" placeholder="Paste message 1 here&#10;Paste message 2 here&#10;Paste message 3 here"></textarea>' +
        '</div>' +
        '<div class="actions">' +
          '<button type="button" id="batch-run-btn" class="btn btn-primary btn-large">Check All Messages</button>' +
          '<button type="button" id="batch-clear-btn" class="btn btn-secondary btn-large">Clear List</button>' +
        '</div>' +
        '<div id="batch-output" style="margin-top: 16px;"></div>' +
      '</section>';

    const input = container.querySelector("#batch-input");
    const sampleBtn = container.querySelector("#batch-sample-btn");
    const runBtn = container.querySelector("#batch-run-btn");
    const clearBtn = container.querySelector("#batch-clear-btn");
    const output = container.querySelector("#batch-output");

    sampleBtn.addEventListener("click", function () {
      input.value = [
        "URGENT: Your bank account will be blocked. Update k.y.c at http://bit.ly/bank-kyc",
        "URGENT: Your bank account will be blocked. Update k.y.c at http://bit.ly/bank-kyc",
        "Hello, are we still meeting for tea at 5 PM?"
      ].join("\n");
    });

    clearBtn.addEventListener("click", function () {
      input.value = "";
      output.innerHTML = "";
    });

    runBtn.addEventListener("click", async function () {
      const lines = input.value
        .split(/\r?\n/)
        .map(function (l) { return l.trim(); })
        .filter(Boolean);

      if (lines.length === 0) {
        output.innerHTML = '<div class="proof-note">Please put at least one message in the box above.</div>';
        return;
      }

      output.innerHTML = '<p class="big-text">Checking ' + lines.length + ' message(s)...</p>';

      try {
        const data = await window.ThreatApi.analyzeBatch(
          lines.map(function (text) { return { text: text, source_type: "sms" }; })
        );
        const sum = data.summary || {};
        const itemsHtml = (data.results || []).map(function (res, i) {
          const cls = res.classification || {};
          const flags = (res.supporting_evidence || {}).anomaly_flags || [];
          const flagHtml = flags.length > 0
            ? '<p class="field-help"><strong>Repeat notice:</strong> ' + escapeHtml(flags.join(" ")) + '</p>'
            : '';
          return (
            '<div class="info-block">' +
              '<div style="display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;align-items:center;">' +
                '<strong>Message ' + (i + 1) + '</strong>' +
                '<span class="badge ' + badgeClass(cls.severity_code) + '">' + escapeHtml(riskWords(cls.severity_code)) + '</span>' +
              '</div>' +
              '<p class="big-text" style="margin-top:6px;">' + escapeHtml((res.raw_evidence || {}).original_text || "") + '</p>' +
              flagHtml +
            '</div>'
          );
        }).join("");

        output.innerHTML =
          '<div class="advice-block info-block">' +
            '<h3>Summary</h3>' +
            '<p class="big-text">Checked <strong>' + escapeHtml(data.total_items) + '</strong> messages. ' +
            'Repeated messages spotted: <strong>' + escapeHtml(sum.repeated_items_count || 0) + '</strong>. ' +
            'Emergency warnings (112): <strong>' + escapeHtml(sum.critical_count || 0) + '</strong>.</p>' +
          '</div>' +
          itemsHtml;
      } catch (err) {
        output.innerHTML =
          '<div class="proof-note">' +
            escapeHtml((err && err.message) ? err.message : "Could not check those messages.") +
          '</div>';
      }
    });
  }

  return { render: render };
})();
