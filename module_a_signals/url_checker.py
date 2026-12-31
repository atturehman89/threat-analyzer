import re
import ipaddress
from urllib.parse import urlparse
from difflib import SequenceMatcher


# Common URL shorteners
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "ow.ly",
    "buff.ly",
    "shorturl.at"
}

# Some potentially risky or commonly abused TLDs
RISKY_TLDS = {
    "xyz", "top", "click", "loan",
    "work", "zip", "mov", "gq", "tk"
}

# Brands used for basic impersonation checks
KNOWN_BRANDS = {
    "google", "paypal", "amazon",
    "microsoft", "apple", "facebook",
    "instagram", "netflix"
}


def extract_urls(text: str) -> list[str]:
    """
    Extract URLs and domain-like strings from a message.
    """

    pattern = r"""(?i)\b(?:https?://|www\.)[^\s<>"']+|\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})\b"""

    matches = re.findall(pattern, text)

    urls = []

    for url in matches:
        url = url.rstrip(".,!?;:)]}")

        if url not in urls:
            urls.append(url)

    return urls


def get_hostname(url: str) -> str:
    """
    Get the hostname from a URL.
    """

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def analyze_one_url(url: str) -> dict:
    """
    Check one URL for suspicious indicators.
    """

    flags = []
    hostname = get_hostname(url)

    if not hostname:
        return {
            "url": url,
            "flags": ["Invalid or unrecognized URL"],
            "risk_level": "high"
        }

    # Check for URL shorteners
    if any(hostname == s or hostname.endswith("." + s)
           for s in SHORTENERS):
        flags.append("Uses a URL shortener")

    # Check for raw IP addresses
    try:
        ipaddress.ip_address(hostname)
        flags.append("Uses a raw IP address instead of a domain")
    except ValueError:
        pass

    # Check for unusual subdomains and hyphens
    parts = hostname.split(".")

    if len(parts) > 3:
        flags.append("Unusually long subdomain structure")

    if hostname.count("-") >= 2:
        flags.append("Heavy hyphenation in domain")

    # Check for suspicious brand impersonation
    domain_label = parts[-2] if len(parts) >= 2 else parts[0]

    for brand in KNOWN_BRANDS:

        if brand in hostname and not (
            hostname == brand + ".com"
            or hostname.endswith("." + brand + ".com")
        ):
            flags.append(
                f"Possible {brand} brand impersonation"
            )
            break

        similarity = SequenceMatcher(
            None, domain_label, brand
        ).ratio()

        if similarity >= 0.80 and domain_label != brand:
            flags.append(
                f"Domain resembles the brand {brand}"
            )
            break

    # Check the top-level domain
    tld = parts[-1]

    if tld in RISKY_TLDS:
        flags.append(f"Uses an uncommon or potentially risky .{tld} TLD")

    # Assign risk level
    if len(flags) >= 3:
        risk = "high"
    elif len(flags) >= 1:
        risk = "medium"
    else:
        risk = "low"

    return {
        "url": url,
        "hostname": hostname,
        "flags": flags,
        "risk_level": risk
    }


def analyze_urls(urls_or_text) -> dict:
    """
    Analyze URLs provided as a message or a list.
    """

    if isinstance(urls_or_text, str):
        urls = extract_urls(urls_or_text)
    else:
        urls = list(urls_or_text)

    results = [
        analyze_one_url(url)
        for url in urls
    ]

    risk_order = {
        "none": 0,
        "low": 1,
        "medium": 2,
        "high": 3
    }

    if not results:
        overall_risk = "none"
    else:
        overall_risk = max(
            (item["risk_level"] for item in results),
            key=lambda risk: risk_order[risk]
        )

    return {
        "extracted_urls": urls,
        "url_details": results,
        "url_risk_level": overall_risk,
        "note": (
            "Heuristic flags are warning indicators, "
            "not standalone proof that a link is malicious."
        )
    }


# Run a small example when this file is executed directly
if __name__ == "__main__":

    message = (
    "Hello! Visit https://google.com "
    "and check https://bit.ly/example "
    "and https://example.xyz"
)

    result = analyze_urls(message)

    print("URL ANALYSIS RESULT")
    print("-------------------")
    print(result)