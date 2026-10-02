"""
Sentrix Detection - Rule-Based Checks

Each function here is one independent, explainable check. Every rule
returns a dictionary with the same shape:

{
    "rule": "short_rule_name",
    "triggered": True/False,
    "weight": int,        # how much this rule contributes to risk_score IF triggered
    "detail": str          # human-readable explanation, always filled in
}

Weights below are PROVISIONAL / TUNABLE constants - reasonable starting
points, not the result of any statistical analysis. They should be
revisited once real labeled data is available (e.g. when an ML model is
introduced later).

This is deliberately a plain list of independent functions rather than a
class hierarchy or plugin system - easy to read, and easy to add a new
rule to without touching existing ones. A future ML model would plug into
engine.py alongside these, not replace this file.
"""

import re

# --- Provisional rule weights (tunable) ---
WEIGHT_SENDER_MISMATCH = 25
WEIGHT_SUSPICIOUS_URL = 20
WEIGHT_URGENT_LANGUAGE = 15
WEIGHT_CREDENTIAL_REQUEST = 22
WEIGHT_GENERIC_GREETING_LINK = 10
WEIGHT_SUSPICIOUS_ATTACHMENT_REF = 15

# A small list of commonly-impersonated brand names, used only to spot a
# mismatch between what the email claims to be from and where it's
# actually from. Not an exhaustive or authoritative list.
KNOWN_BRANDS = [
    "paypal", "amazon", "microsoft", "apple", "google",
    "facebook", "netflix", "bank", "irs", "dhl", "fedex",
]

URL_SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"]

URGENT_PHRASES = [
    "act now", "act immediately", "immediate action", "verify your account",
    "account will be suspended", "account has been suspended", "urgent",
    "final notice", "limited time", "click here now", "your account will be locked",
]

CREDENTIAL_PHRASES = [
    "your password", "enter your password", "one-time password", "otp",
    "pin number", "social security number", "confirm your account",
    "verify your identity", "update your payment", "confirm your password",
]

GENERIC_GREETINGS = ["dear customer", "dear user", "dear member", "valued customer"]

SUSPICIOUS_ATTACHMENT_HINTS = [
    ".exe", ".scr", ".bat", ".vbs", ".js\"", "password protected archive",
    ".pdf.exe", ".doc.exe",
]


def sender_domain_mismatch(parsed: dict) -> dict:
    """Checks whether the display name references a known brand while the
    actual sender domain does not match that brand."""
    name = (parsed.get("sender_name") or "").lower()
    address = (parsed.get("sender_address") or "").lower()
    domain = address.split("@")[-1] if "@" in address else ""

    for brand in KNOWN_BRANDS:
        if brand in name and brand not in domain:
            return {
                "rule": "sender_domain_mismatch",
                "triggered": True,
                "weight": WEIGHT_SENDER_MISMATCH,
                "detail": (
                    f"Display name references '{brand}' but the sender domain "
                    f"('{domain or 'unknown'}') does not match."
                ),
            }

    return {
        "rule": "sender_domain_mismatch",
        "triggered": False,
        "weight": WEIGHT_SENDER_MISMATCH,
        "detail": "No mismatch found between display name and sender domain.",
    }


def suspicious_urls(indicators: dict) -> dict:
    """Checks extracted URLs for IP-based links, known shorteners, and
    lookalike brand domains (e.g. 'paypal-secure-login.com')."""
    urls = indicators.get("urls", [])
    domains = indicators.get("domains", [])
    findings = []

    for url in urls:
        for shortener in URL_SHORTENERS:
            if shortener in url:
                findings.append(f"URL shortener detected: {url}")

    for domain in domains:
        host = domain.split(":")[0]
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
            findings.append(f"URL uses a raw IP address instead of a domain: {host}")
        for brand in KNOWN_BRANDS:
            if brand in host and "-" in host:
                findings.append(f"Possible lookalike domain for '{brand}': {host}")

    if findings:
        return {
            "rule": "suspicious_urls",
            "triggered": True,
            "weight": WEIGHT_SUSPICIOUS_URL,
            "detail": "; ".join(findings),
        }

    return {
        "rule": "suspicious_urls",
        "triggered": False,
        "weight": WEIGHT_SUSPICIOUS_URL,
        "detail": "No suspicious URL patterns found.",
    }


def urgent_language(parsed: dict) -> dict:
    """Checks the body for urgency/threat phrases commonly used to
    pressure a recipient into acting without thinking."""
    body = (parsed.get("body") or "").lower()
    matched = [phrase for phrase in URGENT_PHRASES if phrase in body]

    if matched:
        return {
            "rule": "urgent_language",
            "triggered": True,
            "weight": WEIGHT_URGENT_LANGUAGE,
            "detail": f"Body contains urgency/threat phrases: {', '.join(matched)}.",
        }

    return {
        "rule": "urgent_language",
        "triggered": False,
        "weight": WEIGHT_URGENT_LANGUAGE,
        "detail": "No urgency/threat language found.",
    }


def credential_request(parsed: dict) -> dict:
    """Checks whether the body asks the recipient to provide or confirm a
    password, OTP, PIN, or similar sensitive information."""
    body = (parsed.get("body") or "").lower()
    matched = [phrase for phrase in CREDENTIAL_PHRASES if phrase in body]

    if matched:
        return {
            "rule": "credential_request",
            "triggered": True,
            "weight": WEIGHT_CREDENTIAL_REQUEST,
            "detail": f"Body appears to request sensitive information: {', '.join(matched)}.",
        }

    return {
        "rule": "credential_request",
        "triggered": False,
        "weight": WEIGHT_CREDENTIAL_REQUEST,
        "detail": "No requests for credentials/OTP/sensitive info found.",
    }


def generic_greeting_with_link(parsed: dict, indicators: dict) -> dict:
    """Checks for a generic, impersonal greeting combined with at least
    one external link - a common low-effort phishing pattern."""
    body = (parsed.get("body") or "").lower()
    has_generic_greeting = any(greeting in body for greeting in GENERIC_GREETINGS)
    has_link = len(indicators.get("urls", [])) > 0

    if has_generic_greeting and has_link:
        return {
            "rule": "generic_greeting_with_link",
            "triggered": True,
            "weight": WEIGHT_GENERIC_GREETING_LINK,
            "detail": "Generic greeting (e.g. 'Dear Customer') combined with an external link.",
        }

    return {
        "rule": "generic_greeting_with_link",
        "triggered": False,
        "weight": WEIGHT_GENERIC_GREETING_LINK,
        "detail": "No generic greeting + external link combination found.",
    }


def suspicious_attachment_reference(parsed: dict) -> dict:
    """Text-based only: checks whether the body mentions risky attachment
    types or patterns. This does not inspect real file uploads - Sentrix
    doesn't accept file attachments yet."""
    body = (parsed.get("body") or "").lower()
    matched = [hint for hint in SUSPICIOUS_ATTACHMENT_HINTS if hint in body]

    if matched:
        return {
            "rule": "suspicious_attachment_reference",
            "triggered": True,
            "weight": WEIGHT_SUSPICIOUS_ATTACHMENT_REF,
            "detail": f"Body references risky attachment patterns: {', '.join(matched)}.",
        }

    return {
        "rule": "suspicious_attachment_reference",
        "triggered": False,
        "weight": WEIGHT_SUSPICIOUS_ATTACHMENT_REF,
        "detail": "No suspicious attachment references found.",
    }


def run_all_rules(parsed: dict, indicators: dict) -> list:
    """Runs every rule and returns the full list of results (both
    triggered and not triggered) - engine.py decides what to do with them."""
    return [
        sender_domain_mismatch(parsed),
        suspicious_urls(indicators),
        urgent_language(parsed),
        credential_request(parsed),
        generic_greeting_with_link(parsed, indicators),
        suspicious_attachment_reference(parsed),
    ]