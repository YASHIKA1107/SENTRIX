"""
Sentrix Detection - Header Forensics (Stage 5) + Source Intelligence (Stage 6)

Analyzes the "Received:" header chain and other identifying headers to
build the "forensics" object returned by POST /analyze.

Kept as its own module rather than folded into parser.py or indicators.py:
parsing a chain of Received headers - each with its own possible IP,
hostname, and timestamp - is a distinct, more involved task than either of
those files currently does.

Stage 5 only extracts and lists IPs. Stage 6 adds "ip_intelligence": the
actual lookup work lives in detection/geolocation.py, and this module just
calls it with the IPs it found.
"""

import re
from email.utils import parsedate_to_datetime

from detection.indicators import IPV4_PATTERN
from detection.geolocation import enrich_ips

# Matches a hostname following "from " or "by " in a Received header, e.g.
#   "from mail.example.com (mail.example.com [203.0.113.5]) by mx.google.com"
#                ^^^^^^^^^^^^^^^^^^                              ^^^^^^^^^^^^^
# Requires at least one dot, so it won't match stray single words.
HOSTNAME_PATTERN = re.compile(
    r"\b(?:from|by)\s+"
    r"([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?)+)",
    re.IGNORECASE,
)

IP_ONLY_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def analyze_received_headers(received_headers: list) -> dict:
    """
    Takes the list of raw "Received:" header strings (in the order
    parser.py found them) and extracts what can be found from each: IPs,
    hostnames, and timestamps.

    Defensive by design: real-world Received headers vary a lot in
    format. If a particular line doesn't match a pattern, it just
    contributes nothing to that list - this function never raises.
    """
    ips = []
    hostnames = []
    timestamps = []

    for line in received_headers:
        if not isinstance(line, str):
            continue  # skip anything unexpected rather than crashing

        for ip in IPV4_PATTERN.findall(line):
            if ip not in ips:
                ips.append(ip)

        for hostname in HOSTNAME_PATTERN.findall(line):
            hostname = hostname.lower()
            # Skip candidates that are actually just an IP address written
            # after "from"/"by" (some servers log the IP with no hostname).
            if hostname not in hostnames and not IP_ONLY_PATTERN.match(hostname):
                hostnames.append(hostname)

        timestamp = _extract_timestamp(line)
        if timestamp:
            timestamps.append(timestamp)

    return {
        "ips": ips,
        "hostnames": hostnames,
        "timestamps": timestamps,
    }


def _extract_timestamp(received_line: str) -> str:
    """
    A Received header's timestamp is conventionally the part after the
    last semicolon, e.g. "...; Tue, 29 Sep 2026 10:00:00 -0700".

    Returns that text as-is if it looks like a real date, otherwise "".
    Never raises - a malformed or missing timestamp just means this
    particular hop contributes no timestamp.
    """
    if ";" not in received_line:
        return ""

    candidate = received_line.rsplit(";", 1)[-1].strip()
    if not candidate:
        return ""

    try:
        parsedate_to_datetime(candidate)  # only used to validate the format
        return candidate
    except (TypeError, ValueError, OverflowError):
        return ""


def _collect_ips_for_intelligence(header_ips: list, indicators: dict) -> list:
    """
    Stage 6: the IPs to look up = relay IPs from the Received headers,
    followed by any IPs found in the email body (indicators["ips"]).
    Order is preserved and duplicates are dropped here; enrich_ips() also
    de-duplicates, so each unique IP is only ever looked up once.
    """
    body_ips = indicators.get("ips", []) if isinstance(indicators, dict) else []
    if not isinstance(body_ips, list):
        body_ips = []

    combined = []
    for ip in list(header_ips) + body_ips:
        if isinstance(ip, str) and ip not in combined:
            combined.append(ip)
    return combined


def _safe_ip_intelligence(ips: list) -> list:
    """Never lets a geolocation problem break /analyze."""
    try:
        return enrich_ips(ips)
    except Exception:
        return []


def build_forensics(parsed: dict, indicators: dict) -> dict:
    """
    Assembles the full "forensics" object for the /analyze response,
    combining Received-header analysis with the other identifying headers
    parser.py already extracted, plus (Stage 6) IP source intelligence.
    """
    received_headers = parsed.get("received_headers", [])
    received_analysis = analyze_received_headers(received_headers)

    ip_intelligence = _safe_ip_intelligence(
        _collect_ips_for_intelligence(received_analysis["ips"], indicators)
    )

    return {
        "received_headers": received_headers,
        "received_count": len(received_headers),
        "ips": received_analysis["ips"],
        "hostnames": received_analysis["hostnames"],
        "timestamps": received_analysis["timestamps"],
        "headers": parsed.get("headers_extra", {}),
        "available": len(received_headers) > 0,
        "ip_intelligence": ip_intelligence,
    }