# Module A — Link Checker, Pattern Spotter & Adversarial Suite (Role 5)

Lightweight, pure-Python URL intelligence, anomaly detection, and adversarial test bank for Module A.

## Files
- `url_checker.py` — `extract_urls(text)` and `analyze_urls(urls_or_text)` detecting URL shorteners (`bit.ly`, `tinyurl.com`, etc.), raw IP addresses, long subdomains, heavy hyphenation, lookalike brand impersonation, and risky TLDs (`.xyz`, `.work`, etc.).
- `anomaly_detector.py` — `detect_anomalies(message_text, sender_id=None, timestamp=None, history=None)` detecting repeated URLs, URL bursts, repeated senders, and duplicate/near-duplicate messages.
- `adversarial_suite.py` — `get_adversarial_cases()` returning 20 structured tricky cases (obfuscated text, Unicode manipulation, prompt injection, critical-threat edge cases, suspicious URLs, and benign controls).
- `tests/test_signals.py` — Unit tests for URL checks, anomaly detection, and adversarial cases.
- `requirements.txt` — Standard library only (`pytest` optional).

## Running Tests
```powershell
cd module_a_signals
..\module_a_backend\venv\Scripts\python.exe -m unittest tests/test_signals.py -v
```
To print all 20 adversarial checks:
```powershell
..\module_a_backend\venv\Scripts\python.exe adversarial_suite.py
```

## Known Limitations
- URL checks are **heuristic indicators**, not standalone proof that a domain is malicious.
- Anomaly checks report factual patterns (e.g., *"3 similar messages seen in recent history"*) without claiming two accounts belong to the same real person.
- Brand impersonation checks cover a curated list of major brands (`google`, `paypal`, `amazon`, `microsoft`, `apple`, `facebook`, `instagram`, `netflix`).
