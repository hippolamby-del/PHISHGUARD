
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

    result = {
        "score": 0,
        "risk": "Low",
        "host": "",
        "findings": []
    }

    if not isinstance(url, str) or not url.strip():
        return {
            "score": 100,
            "risk": "High",
            "host": "",
            "findings": ["No valid URL was provided."]
        }

    url = url.strip()

    if len(url) > 2048:
        return {
            "score": 100,
            "risk": "High",
            "host": "",
            "findings": ["URL exceeds supported length."]
        }

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError("Unsupported scheme")

        if not parsed.hostname:
            raise ValueError("Missing hostname")

        # Validate port
        _ = parsed.port

        host = parsed.hostname.lower().rstrip(".")
        host = host.encode("idna").decode("ascii")

        if not host or any(c.isspace() for c in host):
            raise ValueError("Invalid hostname")

        # Validate hostname structure
        try:
            ipaddress.ip_address(host)
        except ValueError:
            labels = host.split(".")

            if (
                len(host) > 253
                or len(labels) < 2
                or any(
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                        label
                    )
                    for label in labels
                )
            ):
                raise ValueError("Invalid hostname structure")

    except (ValueError, UnicodeError):
        return {
            "score": 100,
            "risk": "High",
            "host": "",
            "findings": ["Invalid or unsupported URL."]
        }

    result["host"] = host

    findings = []
    score = 0

    def add_finding(message, points):
        nonlocal score

        if message not in findings:
            findings.append(message)
            score += points

    # 1. IP address detection
    try:
        ipaddress.ip_address(host)

        add_finding(
            "URL uses an IP address instead of a domain.",
            25
        )

    except ValueError:
        pass

    # 2. HTTPS detection
    if parsed.scheme.lower() != "https":
        add_finding(
            "URL does not use HTTPS.",
            10
        )

    # 3. Embedded credentials
    if parsed.username is not None or parsed.password is not None:
        add_finding(
            "URL contains embedded user information.",
            25
        )

    # 4. Punycode detection
    if "xn--" in host:
        add_finding(
            "Domain contains encoded international characters.",
            20
        )

    # 5. Hostname length
    if len(host) > 50:
        add_finding(
            "Hostname is unusually long.",
            15
        )

    # 6. Excessive subdomains
    labels = host.split(".")

    if len(labels) > 4:
        add_finding(
            "Domain contains many subdomains.",
            10
        )

    # 7. URL shortener detection
    if any(
        host == shortener or host.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    ):
        add_finding(
            "URL uses a shortening service.",
            15
        )

    # 8. Suspicious keyword detection
    text_to_check = (
        host + "/" + parsed.path + "?" + parsed.query
    ).lower()

    matches = sorted(
        keyword
        for keyword in SUSPICIOUS_KEYWORDS
        if re.search(
            r"(^|[^a-z0-9])"
            + re.escape(keyword)
            + r"([^a-z0-9]|$)",
            text_to_check
        )
    )

    if matches:
        add_finding(
            "Suspicious keywords detected: "
            + ", ".join(matches),
            min(len(matches) * 5, 20)
        )

    # 9. Brand impersonation detection
    hostname_labels = host.split(".")

    for brand, official_domain in BRAND_DOMAINS.items():

        brand_found = any(
            brand in re.split(r"[-_]", label)
            for label in hostname_labels
        )

        is_official = (
            host == official_domain
            or host.endswith("." + official_domain)
        )

        if brand_found and not is_official:
            add_finding(
                f"{brand.title()} name appears in a "
                "domain that is not its official domain.",
                45
            )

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
