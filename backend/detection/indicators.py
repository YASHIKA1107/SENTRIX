"""
Sentrix Detection - Indicator Extraction

Pulls out URLs, domains, and IP addresses mentioned in an email's body
(and, for IPs, its headers). These are just the "what did we find" facts -
whether any of them are suspicious is decided separately in rules.py.
"""

import re
from urllib.parse import urlparse

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+")
IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")


def extract_indicators(parsed_email: dict) -> dict:
    """
    Given a parsed email dict (from parser.py), returns:

    {
        "urls": [str, ...],
        "domains": [str, ...],
        "ips": [str, ...]
    }

    Lists are de-duplicated but keep their first-seen order.
    """
    body = parsed_email.get("body", "") or ""
    headers_text = " ".join(parsed_email.get("headers", {}).values())
    combined_text = f"{body}\n{headers_text}"

    urls = _unique(URL_PATTERN.findall(body))
    domains = _unique([_domain_from_url(url) for url in urls if _domain_from_url(url)])
    ips = _unique(IPV4_PATTERN.findall(combined_text))

    return {
        "urls": urls,
        "domains": domains,
        "ips": ips,
    }


def _domain_from_url(url: str) -> str:
    try:
        return urlparse(url).netloc.lower()
    except ValueError:
        return ""


def _unique(items):
    seen = set()
    result = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result