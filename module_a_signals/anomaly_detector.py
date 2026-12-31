import re
from collections import Counter
from difflib import SequenceMatcher


def detect_anomalies(
    message_text: str,
    sender_id: str | None = None,
    timestamp: str | None = None,
    history: list | None = None,
) -> dict:
    """
    Detect repeated URLs, URL bursts, repeated senders, and duplicate/near-duplicate
    messages across history.

    Backward-compatible with single-message calls:
        detect_anomalies(message_text)
    """
    text = message_text or ""
    pattern = r"""(?i)\b(?:https?://|www\.)[^\s<>"']+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})\b"""

    urls = re.findall(pattern, text)
    urls = [url.rstrip(".,!?;:)]}") for url in urls]
    url_counts = Counter(url.lower() for url in urls)

    anomalies = []
    anomaly_flags = []

    # 1. Single-message repeated URLs
    for url, count in url_counts.items():
        if count >= 3:
            reason = f"The same URL ({url}) appeared {count} times in one message."
            anomalies.append({
                "type": "Repeated URL",
                "url": url,
                "count": count,
                "reason": reason,
            })
            anomaly_flags.append(f"Repeated URL: {reason}")

    # 2. Single-message URL burst
    if len(urls) >= 5:
        reason = f"The message contains {len(urls)} URLs."
        anomalies.append({
            "type": "URL Burst",
            "count": len(urls),
            "reason": reason,
        })
        anomaly_flags.append(f"URL Burst: {reason}")

    # 3. Cross-message checks against history (if provided)
    repeat_count = 0
    sender_count = 0
    if isinstance(history, list) and history:
        norm_current = " ".join(text.lower().split())

        for item in history:
            if isinstance(item, dict):
                hist_text = str(item.get("text") or item.get("message_text") or "")
                hist_sender = item.get("sender_id")
            else:
                hist_text = str(item or "")
                hist_sender = None

            if sender_id and hist_sender and str(hist_sender) == str(sender_id):
                sender_count += 1

            norm_hist = " ".join(hist_text.lower().split())
            if norm_current and norm_hist:
                if norm_current == norm_hist or SequenceMatcher(None, norm_current, norm_hist).ratio() >= 0.85:
                    repeat_count += 1

        if sender_id and sender_count >= 2:
            reason = f"Sender '{sender_id}' appeared {sender_count + 1} times in recent history."
            anomalies.append({
                "type": "Repeated Sender",
                "sender_id": sender_id,
                "count": sender_count + 1,
                "reason": reason,
            })
            anomaly_flags.append(f"Repeated Sender: {reason}")

        if repeat_count >= 1:
            total_similar = repeat_count + 1
            reason = f"{total_similar} similar messages seen in recent history."
            anomalies.append({
                "type": "Duplicate / Near-Duplicate Content",
                "count": total_similar,
                "reason": reason,
            })
            anomaly_flags.append(f"Duplicate Content: {reason}")

    is_anomalous = len(anomalies) > 0
    summary = "; ".join(anomaly_flags) if anomaly_flags else "No unusual pattern detected."

    return {
        # Original Role 5 keys (preserved for backward compatibility)
        "total_urls": len(urls),
        "anomalies_found": len(anomalies),
        "anomalies": anomalies,
        "status": "Anomaly detected" if is_anomalous else "No unusual pattern detected",
        # PDF-contract keys
        "is_anomalous": is_anomalous,
        "anomaly_flags": anomaly_flags,
        "repeat_count": repeat_count,
        "summary": summary,
    }


if __name__ == "__main__":
    sample_message = """
    Visit https://example.com
    Visit https://example.com
    Visit https://example.com
    Visit https://google.com
    """
    print(detect_anomalies(sample_message))
