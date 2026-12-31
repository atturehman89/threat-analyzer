// components/InputPanel.js - Senior-friendly, numbered step-by-step input form.

window.InputPanel = {
  render: function (container, options) {
    const presets = options.presets || [];
    const onSubmit = options.onSubmit;
    const onClear = options.onClear;

    container.innerHTML =
      '<section class="card step-card" aria-labelledby="step1-title">' +
        '<h2 id="step1-title"><span class="step-badge">1</span> Try an example (optional)</h2>' +
        '<p class="helper-text">Tap any button below to fill the box automatically and see how this checker works.</p>' +
        '<div id="presets-container" class="presets-bar"></div>' +
      '</section>' +

      '<section class="card step-card" aria-labelledby="step2-title">' +
        '<h2 id="step2-title"><span class="step-badge">2</span> Put the suspicious message here</h2>' +
        '<form id="analyze-form">' +
          '<div class="form-group">' +
            '<label for="message-input">Paste or type the message</label>' +
            '<textarea id="message-input" name="text" placeholder="Example: Your bank account will be blocked today..."></textarea>' +
            '<p class="field-help">You can copy a text message, WhatsApp message, or email and paste it here.</p>' +
          '</div>' +

          '<div class="form-row">' +
            '<div class="form-group">' +
              '<label for="source-type">Where did you get it?</label>' +
              '<select id="source-type" name="source_type">' +
                '<option value="sms">Phone Text (SMS)</option>' +
                '<option value="whatsapp">WhatsApp Message</option>' +
                '<option value="email">Email</option>' +
                '<option value="url">Website Link</option>' +
                '<option value="unknown">Not sure</option>' +
              '</select>' +
            '</div>' +

            '<div class="form-group">' +
              '<label for="url-input">Any link inside? (optional)</label>' +
              '<input type="text" id="url-input" placeholder="Example: https://..." />' +
            '</div>' +
          '</div>' +

          '<div class="form-group">' +
            '<label for="file-input">Or attach a photo, voice note, or text file (optional)</label>' +
            '<input type="file" id="file-input" accept=".png,.jpg,.jpeg,.wav,.mp3,.txt,.eml" />' +
            '<p class="field-help">Allowed: photo (.png, .jpg), voice note (.mp3, .wav), or text file (.txt, .eml). Max 10 MB.</p>' +
            '<p id="file-picked" class="field-help">No file chosen.</p>' +
          '</div>' +

          '<div class="actions">' +
            '<button type="submit" class="btn btn-primary btn-large">Check This Message</button>' +
            '<button type="button" id="clear-btn" class="btn btn-secondary btn-large">Clear &amp; Start Over</button>' +
          '</div>' +
        '</form>' +
      '</section>';

    const presetsContainer = container.querySelector("#presets-container");
    const form = container.querySelector("#analyze-form");
    const messageInput = container.querySelector("#message-input");
    const sourceSelect = container.querySelector("#source-type");
    const urlInput = container.querySelector("#url-input");
    const fileInput = container.querySelector("#file-input");
    const filePicked = container.querySelector("#file-picked");
    const clearBtn = container.querySelector("#clear-btn");

    presets.forEach(function (preset) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "preset-btn";
      btn.textContent = preset.label;
      btn.addEventListener("click", function () {
        sourceSelect.value = preset.source_type;
        messageInput.value = preset.text;
        urlInput.value = "";
        fileInput.value = "";
        filePicked.textContent = "No file chosen.";
        messageInput.focus();
      });
      presetsContainer.appendChild(btn);
    });

    fileInput.addEventListener("change", function () {
      if (fileInput.files && fileInput.files.length > 0) {
        filePicked.textContent = "Selected file: " + fileInput.files[0].name;
      } else {
        filePicked.textContent = "No file chosen.";
      }
    });

    clearBtn.addEventListener("click", function () {
      messageInput.value = "";
      urlInput.value = "";
      sourceSelect.value = "sms";
      fileInput.value = "";
      filePicked.textContent = "No file chosen.";
      if (onClear) onClear();
      messageInput.focus();
    });

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      const file = fileInput.files && fileInput.files.length > 0 ? fileInput.files[0] : null;
      if (onSubmit) {
        onSubmit({
          text: messageInput.value.trim(),
          url: urlInput.value.trim(),
          source_type: sourceSelect.value,
          file: file,
          filename: file ? file.name : ""
        });
      }
    });
  }
};
