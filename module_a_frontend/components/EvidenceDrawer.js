// components/EvidenceDrawer.js - Shows EXACT original input separately from AI guesses.

window.EvidenceDrawer = (function () {
  function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str == null ? "" : String(str);
    return div.innerHTML;
  }

  function formatSize(bytes) {
    if (bytes == null || isNaN(bytes)) return "";
    if (bytes < 1024) return bytes + " bytes";
    if (bytes < 1024 * 1024) return Math.round(bytes / 1024) + " KB";
    return (bytes / (1024 * 1024)).toFixed(1) + " MB";
  }

  function renderEmpty(container) {
    container.innerHTML = "";
  }

  function render(container, data) {
    const raw = data.raw_evidence || {};
    const urls = raw.extracted_urls || [];
    const meta = raw.metadata || {};
    const notes = Array.isArray(meta.extraction_notes) ? meta.extraction_notes : [];

    const urlsHtml = urls.length > 0
      ? '<ul class="plain-list">' + urls.map(function (u) { return '<li><code>' + escapeHtml(u) + '</code></li>'; }).join("") + '</ul>'
      : '<p class="helper-text">No website links were found in what you sent.</p>';

    const fileSizeStr = meta.file_size_bytes != null ? " (" + formatSize(meta.file_size_bytes) + ")" : "";
    const fileHtml = meta.uploaded_filename
      ? '<div class="info-block">' +
          '<h3>File you attached</h3>' +
          '<p class="big-text">' + escapeHtml(meta.uploaded_filename + fileSizeStr) + '</p>' +
          (notes.length > 0
            ? '<ul class="plain-list">' + notes.map(function (n) { return "<li>" + escapeHtml(n) + "</li>"; }).join("") + '</ul>'
            : '') +
        '</div>'
      : '';

    const extractedDifferent = raw.extracted_text && raw.extracted_text !== raw.original_text;
    const extractedHtml = extractedDifferent
      ? '<div class="info-block">' +
          '<h3>Text read from your file</h3>' +
          '<div class="evidence-quote">' + escapeHtml(raw.extracted_text) + '</div>' +
        '</div>'
      : '';

    container.innerHTML =
      '<section class="card evidence-section" aria-labelledby="evidence-title">' +
        '<h2 id="evidence-title">Exact copy of what you sent <span class="tag-fact">Not a guess</span></h2>' +
        '<p class="helper-text">We keep this box separate so you can always see the real message without any changes.</p>' +

        '<div class="evidence-quote">' +
          escapeHtml(raw.original_text || "(No text was typed — only a file was attached.)") +
        '</div>' +

        fileHtml +
        extractedHtml +

        '<div class="info-block">' +
          '<h3>Website links found inside</h3>' +
          urlsHtml +
        '</div>' +
      '</section>';
  }

  return { render: render, renderEmpty: renderEmpty };
})();
