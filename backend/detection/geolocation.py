"""
Stage 6 - IP Geolocation & Source Intelligence.

Enriches IP addresses (already extracted from email headers) with basic
source information. Only the bare IP address is ever sent to the external
service - never any part of the email.

Uses only the Python standard library (no new dependencies).
Public API: enrich_ips(ips) -> list[dict]
"""

import ipaddress
import json
import os
import urllib.request

# ipwho.is: free, HTTPS, no API key. Override with SENTRIX_GEO_URL for testing
# (must contain "{ip}").
GEO_URL = os.environ.get("SENTRIX_GEO_URL", "https://ipwho.is/{ip}")
TIMEOUT_SECONDS = 4
MAX_LOOKUPS = 10  # cap external requests per /analyze call

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def classify_ip(ip_text):
    """Return (ip_type, parsed_ip). ip_type: public/private/loopback/reserved/invalid."""
    try:
        ip = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return "invalid", None
    if ip.is_loopback:
        return "loopback", ip
    if ip.version == 4 and any(ip in net for net in _PRIVATE_NETS):
        return "private", ip
    if not ip.is_global:  # link-local, documentation ranges, multicast, etc.
        return "reserved", ip
    return "public", ip


def _clean(value):
    """Empty/missing values become None so the frontend can show 'Unavailable'."""
    if value is None or value == "":
        return None
    return value


def _fetch(ip):
    """Make one request for one IP. Returns parsed JSON dict, or None on any failure."""
    try:
        url = GEO_URL.format(ip=ip)
        req = urllib.request.Request(url, headers={"User-Agent": "SENTRIX/1.0"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _parse_response(ip, data):
    """Convert the service response into our intelligence object (or 'unavailable')."""
    unavailable = {"ip": ip, "type": "public", "status": "unavailable"}
    if not isinstance(data, dict) or data.get("success") is not True:
        return unavailable

    conn = data.get("connection") or {}
    asn = _clean(conn.get("asn"))
    result = {
        "ip": ip,
        "type": "public",
        "country": _clean(data.get("country")),
        "region": _clean(data.get("region")),
        "city": _clean(data.get("city")),
        "isp": _clean(conn.get("isp")),
        "organization": _clean(conn.get("org")),
        "asn": f"AS{asn}" if asn is not None else None,
        "latitude": _clean(data.get("latitude")),
        "longitude": _clean(data.get("longitude")),
    }
    # If nothing useful came back, treat as unavailable rather than "available".
    useful = [result[k] for k in ("country", "region", "city", "isp", "organization", "asn")]
    result["status"] = "available" if any(v is not None for v in useful) else "unavailable"
    return result


def lookup_ip(ip_text):
    """Build the intelligence object for one IP. Never raises."""
    ip_type, parsed = classify_ip(ip_text)
    ip_str = str(parsed) if parsed is not None else str(ip_text)

    if ip_type == "invalid":
        return {"ip": ip_str, "type": "invalid", "status": "invalid_ip"}
    if ip_type != "public":
        return {"ip": ip_str, "type": ip_type, "status": "not_geolocated"}
    return _parse_response(ip_str, _fetch(ip_str))


def enrich_ips(ips):
    """
    Return one intelligence object per UNIQUE IP (order preserved).
    Duplicates cause only one lookup. Never raises.
    """
    results = []
    seen = set()
    lookups = 0
    for raw in ips or []:
        key = str(raw).strip()
        if not key or key in seen:
            continue
        seen.add(key)
        try:
            ip_type, parsed = classify_ip(key)
            if ip_type == "public":
                if lookups >= MAX_LOOKUPS:
                    results.append({"ip": str(parsed), "type": "public", "status": "unavailable"})
                    continue
                lookups += 1
            results.append(lookup_ip(key))
        except Exception:
            results.append({"ip": key, "type": "unknown", "status": "unavailable"})
    return results