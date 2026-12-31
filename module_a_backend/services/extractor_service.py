"""
services/extractor_service.py - Adapter for Role 3 (module_a_extractor).

Connects Role 3's extract_communication(text, file_info, source_type, metadata)
into Module A's backend pipeline, with a safe pass-through fallback if unavailable.
"""

import os
import sys

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from module_a_extractor.extractor import extract_communication as _role3_extract  # noqa: E402
    _ROLE3_AVAILABLE = True
except Exception as _import_err:  # pragma: no cover
    _role3_extract = None
    _ROLE3_AVAILABLE = False
    _ROLE3_IMPORT_ERROR = str(_import_err)


def extract_content(text="", file=None, source_type=None, metadata=None):
    """
    Standard interface expected by pipeline.py.

    Returns:
      - source_type (str)
      - original_text (str)
      - extracted_text (str)
      - metadata (dict)
      - extraction_notes (list[str])
    """
    safe_metadata = dict(metadata) if isinstance(metadata, dict) else {}
    raw_text = (text or "").strip()

    file_info = None
    if isinstance(file, dict) and file.get("original_filename"):
        file_info = file
    elif file is not None and getattr(file, "filename", ""):
        orig = os.path.basename(file.filename)
        file_info = {
            "path": None,
            "original_filename": orig,
            "safe_filename": orig,
            "size_bytes": None,
            "extension": os.path.splitext(orig)[1].lower(),
        }

    if _ROLE3_AVAILABLE:
        res = _role3_extract(
            text=raw_text,
            file_info=file_info,
            source_type=source_type,
            metadata=safe_metadata,
        )
        merged_meta = dict((res.get("raw_evidence") or {}).get("file_metadata") or safe_metadata)
        merged_meta["role3_connected"] = True
        return {
            "source_type": res.get("source_type", source_type or "unknown"),
            "original_text": raw_text,
            "extracted_text": res.get("combined_text", raw_text),
            "metadata": merged_meta,
            "extraction_notes": res.get("extraction_notes", []),
        }

    # Safe fallback if module_a_extractor cannot be imported
    safe_metadata["role3_connected"] = False
    return {
        "source_type": source_type or "unknown",
        "original_text": raw_text,
        "extracted_text": raw_text,
        "metadata": safe_metadata,
        "extraction_notes": [f"Role 3 extractor unavailable: {_ROLE3_IMPORT_ERROR}"],
    }
