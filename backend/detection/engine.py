"""
Sentrix Detection - Engine

The single orchestrator for Sentrix's detection. This is the one place that:
  1. Parses the raw email
  2. Extracts indicators (URLs, domains, IPs)
  3. Runs every rule
  4. Turns triggered rules into a RULE score
  5. Reports SPF/DKIM/DMARC status honestly (verified / failed / unavailable)
  6. (Stage 5) Builds the header-forensics object
  7. (Stage 9) Asks the ML model for an assessment and combines it with the
     rule score into a transparent hybrid score

The rule engine is NOT replaced. If the ML model is unavailable for any
reason, the result is exactly the rule-based result from before Stage 9.
"""

import re

from detection.parser import parse_email
from detection.indicators import extract_indicators
from detection.rules import run_all_rules
from detection.forensics import build_forensics
from detection.ml_integration import get_ml_assessment

# --- Provisional / tunable classification bands ---
# These are starting points for a rule-based system, not statistically
# derived thresholds. They should be revisited once real labeled data
# exists.
SCORE_CAP = 100
BAND_SUSPICIOUS_MIN = 1
BAND_PHISHING_MIN = 40

# NOTE: a score of 0 means "no rule triggered", which is NOT proof that an
# email is safe. To use the label "safe" instead, change the text below.
CLASSIFICATION_NO_INDICATORS = "no indicators found"
CLASSIFICATION_SUSPICIOUS = "suspicious"
CLASSIFICATION_PHISHING = "phishing"

# --- Stage 9: hybrid score ---
#   hybrid_score = round_half_up(RULE_WEIGHT * rule_score + ML_WEIGHT * ml_score)
# clamped to 0-100. Both inputs are deterministic, so the output is too.
RULE_WEIGHT = 0.6
ML_WEIGHT = 0.4
# The ML model "flags" an email when its phishing score is at least this.
ML_FLAG_MIN = 50

SCORE_TYPE_RULE_ONLY = "heuristic_rule_based"
SCORE_TYPE_HYBRID = "hybrid_rule_ml"


def analyze_email(raw_email: str) -> dict:
    """
    Runs the full detection pipeline on raw email text and returns the
    structured result.
    """
    parsed = parse_email(raw_email)
    indicators = extract_indicators(parsed)
    rule_results = run_all_rules(parsed, indicators)

    triggered_rules = [r for r in rule_results if r["triggered"]]
    rule_score = min(sum(r["weight"] for r in triggered_rules), SCORE_CAP)

    ml = get_ml_assessment(parsed, raw_email)
    risk_score, classification, score_type = _combine(rule_score, bool(triggered_rules), ml)

    reasons = [
        {"rule": r["rule"], "detail": r["detail"], "weight": r["weight"]}
        for r in triggered_rules
    ]

    forensics = build_forensics(parsed, indicators)

    return {
        "classification": classification,
        "risk_score": risk_score,
        "risk_score_type": score_type,  # "hybrid_rule_ml" or "heuristic_rule_based"; NOT a probability
        "reasons": reasons,
        "indicators": indicators,
        "authentication": _check_authentication(parsed["headers"]),
        "parsed": {
            "subject": parsed["subject"],
            "sender": parsed["sender_raw"],
        },
        "forensics": forensics,
        "ml": ml,
        "score_breakdown": {
            "rule_score": rule_score,
            "ml_score": ml["score"],
            "hybrid_score": risk_score if ml["available"] else None,
            "rule_weight": RULE_WEIGHT,
            "ml_weight": ML_WEIGHT,
        },
    }


def _combine(rule_score: int, has_rule_hits: bool, ml: dict):
    """
    Returns (risk_score, classification, risk_score_type).

    ML unavailable -> exactly the original rule-based behaviour.

    ML available:
      risk_score = clamp(round_half_up(0.6 * rule_score + 0.4 * ml_score), 0, 100)
      classification:
        risk_score >= 40                                   -> "phishing"
        risk_score >= 1 AND (a rule fired OR ML score >= 50) -> "suspicious"
        otherwise                                          -> "no indicators found"

    Why the third line is not simply "risk_score == 0": the ML score is
    almost never exactly 0, so a clean email would get a hybrid score of
    1-5 and be labelled "suspicious" just for that. "no indicators found"
    therefore keeps its original meaning: no rule fired AND the ML model
    did not flag the email. The 40+ phishing threshold is unchanged.
    """
    if not ml["available"]:
        return rule_score, _classify(rule_score), SCORE_TYPE_RULE_ONLY

    hybrid = int(RULE_WEIGHT * rule_score + ML_WEIGHT * ml["score"] + 0.5)  # round half up
    hybrid = max(0, min(SCORE_CAP, hybrid))

    if hybrid >= BAND_PHISHING_MIN:
        classification = CLASSIFICATION_PHISHING
    elif hybrid >= BAND_SUSPICIOUS_MIN and (has_rule_hits or ml["score"] >= ML_FLAG_MIN):
        classification = CLASSIFICATION_SUSPICIOUS
    else:
        classification = CLASSIFICATION_NO_INDICATORS
    return hybrid, classification, SCORE_TYPE_HYBRID


def _classify(risk_score: int) -> str:
    if risk_score >= BAND_PHISHING_MIN:
        return CLASSIFICATION_PHISHING
    if risk_score >= BAND_SUSPICIOUS_MIN:
        return CLASSIFICATION_SUSPICIOUS
    return CLASSIFICATION_NO_INDICATORS


def _check_authentication(headers: dict) -> dict:
    """
    Reports SPF/DKIM/DMARC status based only on what's actually present in
    the headers. Never guesses:
      - "verified"    -> the header explicitly says pass
      - "failed"      -> the header explicitly says fail/softfail/none/etc.
      - "unavailable" -> no relevant header/evidence was present at all

    Unchanged from Stage 3/4, per this stage's instruction to preserve
    existing authentication behavior.
    """
    auth_results = headers.get("authentication-results", "")

    spf = _extract_auth_status(auth_results, "spf")
    if spf == "unavailable":
        # Some mail servers put the SPF result in a separate header instead.
        spf = _status_from_received_spf(headers.get("received-spf", ""))

    return {
        "SPF": spf,
        "DKIM": _extract_auth_status(auth_results, "dkim"),
        "DMARC": _extract_auth_status(auth_results, "dmarc"),
    }


def _extract_auth_status(auth_results_header: str, mechanism: str) -> str:
    if not auth_results_header:
        return "unavailable"

    match = re.search(rf"{mechanism}=(\w+)", auth_results_header, re.IGNORECASE)
    if not match:
        return "unavailable"

    result_value = match.group(1).lower()
    return "verified" if result_value == "pass" else "failed"


def _status_from_received_spf(received_spf_header: str) -> str:
    """The Received-SPF header starts with the result word, e.g. 'pass ...'."""
    words = received_spf_header.strip().split()
    if not words:
        return "unavailable"
    return "verified" if words[0].lower() == "pass" else "failed"
