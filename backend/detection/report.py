"""
Sentrix Detection - Forensic Report (Stage 7)

Turns the result of the existing analysis (engine.analyze_email) into a
structured forensic evidence report.

Design rules:
  - No detection logic here. The report only RE-ARRANGES what the engine
    already produced; it never re-scores or re-classifies anything.
  - No network calls here. (Any IP lookups already happened inside the
    engine, in Stage 6. This module only reads their results.)
  - The raw email is never stored in the report - only its SHA-256 hash,
    the parsed metadata, the extracted indicators and the forensic evidence.
  - Missing information stays missing (None / empty list) rather than
    being guessed or filled in.
  - (Stage 9) ML information is copied from the analysis result as-is under
    "ml_evidence" and "score_breakdown"; nothing is recomputed here.
"""

import hashlib
import uuid
from datetime import datetime, timezone

REPORT_VERSION = "1.0"
HASH_ALGORITHM = "SHA-256"

# Fields of each IP-intelligence entry, in a fixed order. Anything the
# geolocation step did not provide is reported as None, never invented.
IP_FIELDS = (
    "ip", "type", "status", "country", "region", "city",
    "isp", "organization", "asn", "latitude", "longitude",
)

# Header fields from Stage 5's forensics["headers"]. Keys are the names used
# in the report; values are the keys Stage 5 uses.
HEADER_FIELDS = (
    ("date", "date"),
    ("from", "from"),
    ("message_id", "message_id"),
    ("reply_to", "reply_to"),
    ("return_path", "return_path"),
    ("user_agent", "user_agent"),
)


def compute_email_hash(raw_email) -> str:
    """Deterministic SHA-256 (64 hex characters) of the raw email text."""
    text = raw_email if isinstance(raw_email, str) else ""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def generate_report_id() -> str:
    return f"SENTRIX-{uuid.uuid4()}"


def utc_timestamp() -> str:
    """ISO 8601 UTC, e.g. 2026-10-01T14:30:05Z"""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _none_if_blank(value):
    """Blank strings / missing values become None so 'not present' is explicit."""
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    return value


def _as_list(value) -> list:
    return list(value) if isinstance(value, (list, tuple)) else []


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _build_ip_entry(entry) -> dict:
    entry = _as_dict(entry)
    return {field: _none_if_blank(entry.get(field)) for field in IP_FIELDS}


def _build_header_forensics(forensics: dict) -> dict:
    headers = _as_dict(forensics.get("headers"))
    section = {"available": bool(forensics.get("available", False))}
    for report_key, source_key in HEADER_FIELDS:
        section[report_key] = _none_if_blank(headers.get(source_key))
    received_headers = _as_list(forensics.get("received_headers"))
    section["received_count"] = len(received_headers)
    section["received_headers"] = received_headers
    section["hostnames"] = _as_list(forensics.get("hostnames"))
    section["ips"] = _as_list(forensics.get("ips"))
    section["timestamps"] = _as_list(forensics.get("timestamps"))
    return section


def _build_notes(analysis: dict, ip_entries: list, header_section: dict) -> list:
    """Plain statements that keep the report honest about what it does NOT prove."""
    ml = _as_dict(analysis.get("ml"))
    if analysis.get("risk_score_type") == "hybrid_rule_ml":
        notes = [
            "The risk score is a hybrid of a rule-based score and a machine-learning "
            "estimate. It is not a probability or a guarantee.",
            "The ML score comes from a model trained on a small demonstration dataset "
            "and is an indicative signal only, not real-world certainty.",
        ]
    else:
        notes = [
            "The risk score is a heuristic rule-based score, not a probability or confidence value.",
        ]
        if "ml" in analysis and not ml.get("available", False):
            notes.append("The ML model was unavailable, so only rule-based detection was used.")
    if analysis.get("classification") == "no indicators found":
        notes.append("No detection rule triggered. This does not prove the email is safe.")
    if not header_section["available"]:
        notes.append("No Received headers were found, so no relay path could be reconstructed.")
    if any(e["status"] == "unavailable" for e in ip_entries):
        notes.append("Geolocation was unavailable for one or more public IPs.")
    if any(e["status"] == "not_geolocated" for e in ip_entries):
        notes.append("Private, loopback and reserved IPs are deliberately not geolocated.")
    return notes


def build_report(raw_email, analysis, report_id=None, generated_at=None) -> dict:
    """
    Build the structured report from the raw email (used ONLY to compute the
    hash) and the dict returned by engine.analyze_email().
    """
    analysis = _as_dict(analysis)
    parsed = _as_dict(analysis.get("parsed"))
    indicators = _as_dict(analysis.get("indicators"))
    authentication = _as_dict(analysis.get("authentication"))
    forensics = _as_dict(analysis.get("forensics"))
    ml = _as_dict(analysis.get("ml"))
    breakdown = _as_dict(analysis.get("score_breakdown"))

    header_section = _build_header_forensics(forensics)
    ip_entries = [_build_ip_entry(e) for e in _as_list(forensics.get("ip_intelligence"))]

    return {
        "report_version": REPORT_VERSION,
        "metadata": {
            "report_id": report_id or generate_report_id(),
            "generated_at": generated_at or utc_timestamp(),
            "email_sha256": compute_email_hash(raw_email),
            "hash_algorithm": HASH_ALGORITHM,
            "generator": "SENTRIX",
        },
        "email_summary": {
            "subject": _none_if_blank(parsed.get("subject")),
            "sender": _none_if_blank(parsed.get("sender")),
            "classification": analysis.get("classification"),
            "risk_score": analysis.get("risk_score"),
            "risk_score_type": analysis.get("risk_score_type"),
        },
        "detection_evidence": {
            "reasons": _as_list(analysis.get("reasons")),
            "urls": _as_list(indicators.get("urls")),
            "domains": _as_list(indicators.get("domains")),
            "ips": _as_list(indicators.get("ips")),
        },
        "authentication_evidence": {
            "SPF": authentication.get("SPF", "unavailable"),
            "DKIM": authentication.get("DKIM", "unavailable"),
            "DMARC": authentication.get("DMARC", "unavailable"),
        },
        "ml_evidence": {
            "available": bool(ml.get("available", False)),
            "classification": ml.get("classification"),
            "score": ml.get("score"),
            "model": ml.get("model"),
        },
        "score_breakdown": {
            "rule_score": breakdown.get("rule_score"),
            "ml_score": breakdown.get("ml_score"),
            "hybrid_score": breakdown.get("hybrid_score"),
            "rule_weight": breakdown.get("rule_weight"),
            "ml_weight": breakdown.get("ml_weight"),
        },
        "header_forensics": header_section,
        "ip_intelligence": ip_entries,
        "notes": _build_notes(analysis, ip_entries, header_section),
    }


def generate_report(raw_email, analyzer=None) -> dict:
    """
    Run the EXISTING analysis on the raw email, then build the report.
    `analyzer` exists only so tests can substitute a fake; normally it is
    engine.analyze_email.
    """
    if analyzer is None:
        from detection.engine import analyze_email  # imported lazily
        analyzer = analyze_email
    return build_report(raw_email, analyzer(raw_email))
