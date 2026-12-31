# Module A — Backend & API (Role 1)

Flask API server for Module A, orchestrating content extraction, URL/anomaly signals, threat classification, and mandatory safety guardrails.

## Setup & Start
```powershell
cd module_a_backend
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe app.py
```
Server runs on `http://127.0.0.1:5000` (`DEBUG = False` for demo readiness).

By default, `services/classifier_service.py` sets `THREAT_CLASSIFIER_BACKEND=rule_based` so the API starts in under 1 second offline. Set `THREAT_CLASSIFIER_BACKEND=auto` in your environment to enable the transformer model when `torch`/`transformers` are installed.

## API Endpoints

### `GET /health`
```powershell
Invoke-RestMethod http://127.0.0.1:5000/health
```
Returns `{"status": "ok", "module": "Module A"}`.

### `POST /analyze` (JSON or `multipart/form-data`)
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/analyze `
  -ContentType "application/json" `
  -Body '{"text":"URGENT: Update k.y.c at http://bit.ly/sbi-kyc or account blocked","source_type":"sms"}'
```
Also accepts `multipart/form-data` with a `file` field (`.png`, `.jpg`, `.jpeg`, `.wav`, `.mp3`, `.txt`, `.eml`, max 10 MB). Temporary files are always deleted in a `finally:` block.

### `POST /analyze/batch`
```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/analyze/batch `
  -ContentType "application/json" `
  -Body '{"items":[{"text":"Update k.y.c at http://bit.ly/a"},{"text":"Update k.y.c at http://bit.ly/a"}]}'
```
Returns `total_items`, `summary` (`by_category`, `by_severity`, `critical_count`, `repeated_items_count`), and `results`.

## Running Tests
```powershell
.\venv\Scripts\python.exe -m unittest tests/test_api.py -v
```
