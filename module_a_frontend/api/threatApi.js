// api/threatApi.js - Connects the webpage to Role 1's Flask server (Day 3).
// Plain-language error messages so any user understands what happened.

window.ThreatApi = (function () {
  const BASE_URL = "http://127.0.0.1:5000";
  const TIMEOUT_MS = 10000;

  async function fetchWithTimeout(url, options) {
    const controller = new AbortController();
    const timer = setTimeout(function () {
      controller.abort();
    }, TIMEOUT_MS);

    try {
      return await fetch(url, Object.assign({}, options, { signal: controller.signal }));
    } finally {
      clearTimeout(timer);
    }
  }

  async function checkHealth() {
    try {
      const response = await fetchWithTimeout(BASE_URL + "/health", { method: "GET" });
      if (!response.ok) return { ok: false };
      const data = await response.json();
      return { ok: data && data.status === "ok", data: data };
    } catch (_err) {
      return { ok: false };
    }
  }

  async function analyzeInput(payload) {
    const text = (payload.text || "").trim();
    const extraUrl = (payload.url || "").trim();
    const combinedText = extraUrl && text.indexOf(extraUrl) === -1
      ? (text + " " + extraUrl).trim()
      : text;

    try {
      let response;
      if (payload.file) {
        const formData = new FormData();
        formData.append("text", combinedText);
        formData.append("source_type", payload.source_type || "unknown");
        formData.append("file", payload.file);
        response = await fetchWithTimeout(BASE_URL + "/analyze", {
          method: "POST",
          body: formData
        });
      } else {
        response = await fetchWithTimeout(BASE_URL + "/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text: combinedText,
            source_type: payload.source_type || "unknown"
          })
        });
      }

      const data = await response.json().catch(function () { return null; });
      if (!response.ok) {
        const serverMsg = (data && data.error) ? data.error : "The checker could not read that message.";
        throw new Error(serverMsg);
      }
      return data;
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new Error("The checker took too long to reply. Please try again in a moment.");
      }
      if (err && err.message && err.message.indexOf("Failed to fetch") !== -1) {
        throw new Error("Could not reach the checker server. Please make sure the Flask server is running on http://127.0.0.1:5000.");
      }
      throw err;
    }
  }

  async function analyzeBatch(items) {
    try {
      const response = await fetchWithTimeout(BASE_URL + "/analyze/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ items: items })
      });
      const data = await response.json().catch(function () { return null; });
      if (!response.ok) {
        const serverMsg = (data && data.error) ? data.error : "Could not check the list of messages.";
        throw new Error(serverMsg);
      }
      return data;
    } catch (err) {
      if (err && err.name === "AbortError") {
        throw new Error("Checking all messages took too long. Please try again.");
      }
      if (err && err.message && err.message.indexOf("Failed to fetch") !== -1) {
        throw new Error("Could not reach the checker server. Please make sure the Flask server is running on http://127.0.0.1:5000.");
      }
      throw err;
    }
  }

  return {
    BASE_URL: BASE_URL,
    checkHealth: checkHealth,
    analyzeInput: analyzeInput,
    analyzeBatch: analyzeBatch
  };
})();
