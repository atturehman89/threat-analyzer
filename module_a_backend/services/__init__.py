"""
services/__init__.py - service adapter layer for Module A backend.

Each service wraps one teammate's module behind a clean, stable function
so app.py and pipeline.py never depend on internal module layouts:
  - extractor_service.py    -> Role 3 (not delivered yet; plug-in point)
  - url_anomaly_service.py  -> Role 5 (module_a_signals)
  - classifier_service.py   -> Role 2 (module_a_nlp)
"""
