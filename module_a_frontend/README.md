# Module A — Frontend & Demo Page (Role 4)

A senior-friendly, plain-language web interface for checking suspicious SMS, WhatsApp messages, emails, links, and attachments.

## Features
- **Numbered 1 → 2 → 3 workflow** with large text (`18px+`), high-contrast colors, and full-width mobile buttons.
- **Plain-language results** (`ResultCard.js`) with prominent Indian emergency/cybercrime helplines (**112** and **1930 / cybercrime.gov.in**) and a clear *"not final proof"* reminder.
- **Separate Raw Evidence** (`EvidenceDrawer.js`) keeping exact original input, extracted file text, and URLs visually apart from computer guesses.
- **Optional Batch Checker** (`BatchPanel.js`) to test multiple messages at once and spot repeated scams.

## How to Run
1. Make sure the Flask backend is running on `http://127.0.0.1:5000`.
2. Open `index.html` directly in any modern browser (or run `python -m http.server 8000` inside `module_a_frontend/` and visit `http://127.0.0.1:8000`).

## 2–3 Minute Live Demo Flow
1. Point out the green **Checker Ready** badge (`/health`).
2. Tap **1. Fake Bank Message** → **Check This Message** to show `phishing` detection, shortened-URL warning, and separate **Exact copy of what you sent**.
3. Tap **2. Blackmail Message** to show Hinglish `extortion` detection and Helpline **1930**.
4. Tap **4. Bomb Threat (Emergency)** to show `P0` Critical alert and Helpline **112**.
5. Scroll to **Optional: Check several messages at once**, tap **Fill 3 Example Messages** → **Check All Messages** to demonstrate repeat detection.
