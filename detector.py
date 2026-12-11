
from urllib.parse import urlparse
import ipaddress
import re

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification",
    "account", "secure", "update", "password",
    "payment", "wallet", "billing", "confirm",
    "reset", "authentication", "authorize"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "cutt.ly", "is.gd", "rb.gy"
}

BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com"
}


def get_risk_level(score):
    if score >= 60:
        return "High"
    elif score >= 25:
        return "Medium"
    return "Low"


def analyze_url(url: str) -> dict:
    """Defensive heuristic URL analysis."""

    url = url.strip()

    result = {
        "score": 0,
        "risk": "Low",
        "host": "",
        "findings": []
    }

    if not url:
        result.update({
            "score": 100,
            "risk": "High",
            "findings": ["No URL was provided."]
        })
        return result

    if len(url) > 2048:
        result.update({
            "score": 100,
            "risk": "High",
            "findings": ["URL exceeds supported length."]
        })
        return result

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError()

        if not parsed.hostname:
            raise ValueError()

        host = parsed.hostname.lower().rstrip(".")
        host = host.encode("idna").decode("ascii")

        if not host or any(c.isspace() for c in host):
            raise ValueError()

    except (ValueError, UnicodeError):
        result.update({
            "score": 100,
            "risk": "High",
            "findings": ["Invalid or unsupported URL."]
        })
        return result

    result["host"] = host

    findings = []
    score = 0

    def add_finding(message, points):
        nonlocal score

        if message not in findings:
            findings.append(message)
            score += points

    # IP address detection
    try:
        ipaddress.ip_address(host)

        add_finding(
            "URL uses an IP address instead of a domain.",
            25
        )

    except ValueError:
        pass

    # HTTPS detection
    if parsed.scheme.lower() != "https":
        add_finding(
            "URL does not use HTTPS.",
            10
        )

    # Embedded credentials
    if parsed.username is not None or parsed.password is not None:
        add_finding(
            "URL contains embedded user information.",
            25
        )

    # Punycode
    if "xn--" in host:
        add_finding(
            "Domain contains encoded international characters.",
            20
        )

    # Hostname length
    if len(host) > 50:
        add_finding(
            "Hostname is unusually long.",
            15
        )

    # Excessive subdomains
    labels = host.split(".")

    if len(labels) > 4:
        add_finding(
            "Domain contains many subdomains.",
            10
        )

    # URL shortener
    if host in URL_SHORTENERS:
        add_finding(
            "URL uses a shortening service.",
            15
        )

    # Suspicious keywords
    text_to_check = (
        host + parsed.path + parsed.query
    ).lower()

    matches = sorted(
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if keyword in text_to_check
    )

    if matches:
        add_finding(
            "Suspicious keywords detected: "
            + ", ".join(matches),
            min(len(matches) * 5, 20)
        )

    # Brand impersonation detection
    for brand, official_domain in BRAND_DOMAINS.items():

        domain_labels = host.split(".")
        brand_label = brand.lower()

        if brand_label in domain_labels:

            is_official = (
                host == official_domain
                or host.endswith("." + official_domain)
            )

            if not is_official:
                add_finding(
                    f"{brand.title()} name appears in a "
                    "domain that is not its official domain.",
                    45
                )

            break

    # Final score
    score = min(score, 100)

    risk = get_risk_level(score)

    if not findings:
        findings.append(
            "No common warning signs detected by this basic analysis."
        )

    result.update({
        "score": score,
        "risk": risk,
        "findings": findings
    })

    return result
