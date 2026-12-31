"""
text_parsers.py - Safe parsers for SMS, emails (.eml), WhatsApp chat exports,
and dangerous attachment inspection (Role 3).
"""

import email
import os
import re
from email import policy
from typing import Any, Dict, List, Optional, Union

RISKY_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".scr", ".vbs", ".js", ".jse",
    ".ps1", ".msi", ".com", ".pif", ".hta", ".docm", ".xlsm", ".pptm",
}

_WHATSAPP_LINE_RE = re.compile(
    r"^\[?(\d{1,2}[/-]\d{1,2}[/-]\d{2,4},?\s+\d{1,2}:\d{2}(?:\s*[APMapm]{2})?)\]?\s*[-–]?\s*([^:]+):\s*(.+)$"
)


def safe_inspect_attachment(filename: str, size_bytes: Optional[int] = None) -> Dict[str, Any]:
    """
    Inspect attachment metadata safely without ever opening or executing it.
    """
    clean_name = os.path.basename(filename or "")
    ext = os.path.splitext(clean_name)[1].lower()
    is_risky = ext in RISKY_EXTENSIONS
    warning = (
        f"Dangerous attachment type '{ext}' detected. Never open or execute it."
        if is_risky
        else None
    )
    return {
        "filename": clean_name,
        "extension": ext,
        "size_bytes": size_bytes,
        "is_risky": is_risky,
        "warning": warning,
    }


def parse_sms_or_text(text: str) -> Dict[str, Any]:
    """Clean plain SMS/text input while preserving original text."""
    raw = text or ""
    cleaned = re.sub(r"[ \t]+", " ", raw).strip()
    return {
        "cleaned_text": cleaned,
        "metadata": {},
    }


def parse_email_or_eml(raw_eml: Union[str, bytes]) -> Dict[str, Any]:
    """
    Safely parse an .eml email (headers, plain-text body, attachment names)
    without ever executing attachments.
    """
    if isinstance(raw_eml, bytes):
        msg = email.message_from_bytes(raw_eml, policy=policy.default)
    else:
        msg = email.message_from_string(raw_eml or "", policy=policy.default)

    subject = str(msg.get("Subject") or "").strip()
    sender = str(msg.get("From") or "").strip()
    recipient = str(msg.get("To") or "").strip()
    date_hdr = str(msg.get("Date") or "").strip()

    body_parts: List[str] = []
    attachments: List[Dict[str, Any]] = []
    notes: List[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            fname = part.get_filename()
            if disp == "attachment" or fname:
                info = safe_inspect_attachment(fname or "unnamed_attachment")
                attachments.append(info)
                if info["warning"]:
                    notes.append(info["warning"])
                continue
            if part.get_content_type() == "text/plain":
                try:
                    content = part.get_content()
                    if isinstance(content, str) and content.strip():
                        body_parts.append(content.strip())
                except Exception:
                    pass
    else:
        try:
            content = msg.get_content()
            if isinstance(content, str) and content.strip():
                body_parts.append(content.strip())
        except Exception:
            pass

    body_text = "\n".join(body_parts).strip()
    combined = f"Subject: {subject}\n{body_text}".strip() if subject else body_text

    return {
        "cleaned_text": combined,
        "metadata": {
            "email_subject": subject,
            "email_from": sender,
            "email_to": recipient,
            "email_date": date_hdr,
            "attachments": attachments,
        },
        "notes": notes,
    }


def parse_chat_export(text: str) -> Dict[str, Any]:
    """
    Parse WhatsApp / chat export lines into messages, senders, and timestamps.
    """
    lines = (text or "").splitlines()
    messages: List[str] = []
    senders: List[str] = []
    timestamps: List[str] = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        match = _WHATSAPP_LINE_RE.match(stripped)
        if match:
            ts, sender, msg_body = match.groups()
            timestamps.append(ts.strip())
            if sender.strip() not in senders:
                senders.append(sender.strip())
            messages.append(msg_body.strip())
        else:
            messages.append(stripped)

    return {
        "cleaned_text": "\n".join(messages).strip(),
        "metadata": {
            "chat_senders": senders,
            "chat_timestamps": timestamps,
            "message_count": len(messages),
        },
    }
