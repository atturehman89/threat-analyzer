# Threat Analyzer (Module A)

A safety-first, multilingual communication threat analyzer that inspects suspicious **SMS, WhatsApp messages, emails, URLs, and attachments** across **English, Hindi (Devanagari), and Hinglish**, while keeping raw evidence strictly separated from AI guesses.

---

## Key Features
- **10 Threat Categories:** `bomb_threats`, `death_threats`, `extortion`, `phishing`, `financial_fraud`, `malware`, `harassment`, `hoax_misinformation`, `account_compromise`, and `unknown_threat`.
- **Mandatory Safety Guardrails:**
  - `bomb_threats` and `death_threats` are locked to **`P0` (Critical)** and never downgraded to "safe" or "fake", even at low AI confidence.
  - `is_verified_real_world` is always `false`; every response includes Indian emergency & cybercrime helplines (**112**, **1930**, **cybercrime.gov.in**).
  - Raw evidence (`original_text`, `extracted_text`, `extracted_urls`, `metadata`) is kept separate from AI conclusions (`classification`).
- **URL & Pattern Intelligence:** Detects URL shorteners (`bit.ly`, `tinyurl.com`), raw IP URLs, lookalike brand impersonation, risky TLDs (`.xyz`, `.work`), repeated URLs, URL bursts, and batch message duplicates.
- **Dual-Mode Web Interface:**
  - **Senior-Friendly Mode (Default):** Large `18px+` typography, high-contrast cards, numbered `1 → 2 → 3` steps, plain everyday words, and giant helpline callouts.
  - **Cyber Mode Toggle:** One-click switch in the header to a black & neon-green cybersecurity theme (`data-theme="cyber"`) with layered CSS grid/scanline textures.
- **Safe File Handling:** Allow-listed extensions (`.png`, `.jpg`, `.jpeg`, `.wav`, `.mp3`, `.txt`, `.eml`), 10 MB cap, `secure_filename()` + UUID prefix, and guaranteed temp-file cleanup in `finally:`.

---

## Architecture
```
[ Frontend (module_a_frontend/) ]
        │  GET /health, POST /analyze, POST /analyze/batch
        ▼
[ Flask API (module_a_backend/app.py) ]
        │
        ▼
[ Pipeline Orchestrator (pipeline.py) ]
   ├──► services/extractor_service.py     ──► module_a_extractor/ (Role 3: OCR, Audio, .eml & Chat)
   ├──► services/url_anomaly_service.py   ──► module_a_signals/   (Role 5: URL & anomaly checks)
   └──► services/classifier_service.py    ──► module_a_nlp/       (Role 2: Multilingual 10-class AI)
        │
        ▼
[ schemas.build_response() ]  ──► Standardized JSON + P0 Safety Guardrails
```

---

## Repository Structure
| Folder | Purpose |
|---|---|
| `module_a_backend/` | Flask API server, central `config.py`, `schemas.py`, `pipeline.py`, service adapters, and API tests |
| `module_a_nlp/` | Multilingual threat classifier (hybrid `mDeBERTa` + fast pure-Python rule fallback), preprocessor, and explainer |
| `module_a_extractor/` | Screenshot OCR, audio WAV/speech inspection, `.eml` email & WhatsApp chat parser, and safe attachment checks |
| `module_a_signals/` | Heuristic URL checker, repeated/burst anomaly detector, and 20-case adversarial suite |
| `module_a_frontend/` | Zero-build HTML/CSS/JS web app with Senior Mode & Cyber Mode toggle |

---

## Quick Start

### 1. Start the Flask Backend
```bash
cd module_a_backend
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/macOS:
# source venv/bin/activate

pip install -r requirements.txt
python app.py
```
The server runs on `http://127.0.0.1:5000`.
*(Uses `THREAT_CLASSIFIER_BACKEND=rule_based` by default for instant offline startup; set `THREAT_CLASSIFIER_BACKEND=auto` to enable the zero-shot transformer when `torch` and `transformers` are installed.)*

### 2. Open the Frontend
Open `module_a_frontend/index.html` directly in your browser (or run `python -m http.server 8000` inside `module_a_frontend/` and visit `http://127.0.0.1:8000`).

---

## API Endpoints

### `GET /health`
```bash
curl http://127.0.0.1:5000/health
```
```json
{"status": "ok", "module": "Module A"}
```

### `POST /analyze`
```bash
curl -X POST http://127.0.0.1:5000/analyze \
  -H "Content-Type: application/json" \
  -d '{"text": "URGENT: Your SBI bank account will be blocked. Update k.y.c at http://bit.ly/sbi-kyc", "source_type": "sms"}'
```

### `POST /analyze/batch`
```bash
curl -X POST http://127.0.0.1:5000/analyze/batch \
  -H "Content-Type: application/json" \
  -d '{"items": [{"text": "Update k.y.c at http://bit.ly/a"}, {"text": "Update k.y.c at http://bit.ly/a"}]}'
```

---

## Running Tests
```bash
# Backend API, 10-category, upload, batch & adversarial tests
cd module_a_backend
python -m unittest tests/test_api.py -v

# URL & anomaly signal tests
cd ../module_a_signals
python -m unittest tests/test_signals.py -v

# Extractor (OCR, audio, .eml & chat parser) tests
cd ../module_a_extractor
python -m unittest tests/test_extractor.py -v
```

---

## Safety Disclaimer
> Automated classifications and heuristic URL flags are screening indicators only — **not** real-world or legal proof. Never dismiss a potential physical threat based on a low score. For emergencies in India, call **112**. For financial cyber fraud, call **1930** or report at **cybercrime.gov.in**.
