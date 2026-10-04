"""
Offline tests for POST /explain (Stage 10, Step 3)

Run from the backend folder:

    python tests\\test_explain_endpoint.py

No real LLM, API key or internet connection is used:
  - the network call to the LLM is replaced with a mock;
  - IP geolocation lookups are replaced with a mock;
  - a TEMPORARY database is used, so your real sentrix.db is never touched.
"""

import json
import os
import sys
import tempfile
import urllib.error
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

# --- Use a throw-away database BEFORE the app is imported ------------------
import models.database as database  # noqa: E402

_TEMP_DIR = tempfile.TemporaryDirectory()
database.DB_PATH = os.path.join(_TEMP_DIR.name, "test_sentrix.db")

import app as sentrix_app  # noqa: E402  (creates the tables in the temp database)
from detection.engine import analyze_email  # noqa: E402
from detection.explainer import build_evidence  # noqa: E402

client = sentrix_app.app.test_client()

KEY = "sk-test-FAKE-KEY-0000"
LLM_ENV = {"SENTRIX_LLM_PROVIDER": "anthropic", "SENTRIX_LLM_API_KEY": KEY}

# An email full of distinctive MARKER strings. If any marker shows up in what
# the (mock) LLM receives, raw email content has leaked.
PHISHING_EMAIL = (
    'From: "PayPal Support" <zzlocalpart.marker@paypal-secure-verify.com>\n'
    "Subject: ZZSUBJECTMARKER Your account will be suspended\n"
    "Received: from mail.evil.net (mail.evil.net [10.77.88.99]) by mx.example.com with ESMTP; Tue, 29 Sep 2026 10:00:00 -0700\n"
    "Authentication-Results: mx.google.com; spf=fail; dkim=pass\n"
    "\n"
    "Dear Customer,\n"
    "\n"
    "Act immediately and verify your account by confirming your password at "
    "http://paypal-secure-verify.com/ZZPATHMARKER/login?token=ZZQUERYMARKER ZZBODYMARKER\n"
)
CLEAN_EMAIL = "From: Alice <alice@example.com>\nSubject: Lunch tomorrow\n\nHi, are we still on for lunch?"
LEAK_MARKERS = ["ZZSUBJECTMARKER", "ZZBODYMARKER", "ZZPATHMARKER", "ZZQUERYMARKER", "zzlocalpart", "10.77.88.99",
                "Dear Customer", "Act immediately", "Authentication-Results", "mail.evil.net", "alice@example.com", "Hi, are we still"]

GOOD_REPLY = {
    "summary": "SENTRIX rated this email as likely phishing, mainly because of its link and wording.",
    "warning_signs": ["The sender's domain looks like a lookalike.", "The message asks for a password."],
    "authentication_note": "SPF failed and DKIM passed; DMARC could not be checked.",
    "evidence_summary": "Several rules fired and the ML estimate also leaned towards phishing.",
    "safety_takeaway": "Do not click links or enter passwords; contact the organisation directly.",
}
CLEAN_REPLY = {
    "summary": "SENTRIX found no indicators in this email, which does not prove it is safe.",
    "warning_signs": [],
    "authentication_note": "Authentication results could not be checked from the pasted headers.",
    "evidence_summary": "No rules fired and the ML estimate was low.",
    "safety_takeaway": "Stay cautious with links and attachments from unexpected senders.",
}

results = []
all_response_text = []  # every response body, scanned at the end for leaks


def check(description, passed):
    results.append(bool(passed))
    print(("PASS  " if passed else "FAIL  ") + description)


@contextmanager
def llm_env(**extra):
    """Real environment with every SENTRIX_LLM_* variable removed, then `extra` set."""
    saved = dict(os.environ)
    for name in list(os.environ):
        if name.startswith("SENTRIX_LLM_"):
            del os.environ[name]
    os.environ.update(extra)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(saved)


class FakeLLM:
    """Stands in for the network call. Records what it was sent."""

    def __init__(self, reply=None, raw=None, error=None):
        self.calls = []
        self._reply, self._raw, self._error = reply, raw, error

    def __call__(self, url, headers, body, timeout):
        self.calls.append({"url": url, "headers": headers, "body": body.decode("utf-8")})
        if self._error:
            raise self._error
        if self._raw is not None:
            return self._raw
        return json.dumps({"content": [{"type": "text", "text": json.dumps(self._reply)}]}).encode()


def post(path, **kwargs):
    response = client.post(path, **kwargs)
    all_response_text.append(response.get_data(as_text=True))
    return response


def explain(email, fake):
    """POST /explain with the mock LLM installed and a valid fake LLM config."""
    with llm_env(**LLM_ENV), mock.patch("detection.llm_client._http_post", fake):
        return post("/explain", json={"raw_email": email})


def history_count():
    return len(client.get("/history").get_json()["history"])


def http_error(code):
    return urllib.error.HTTPError("https://x.example", code, "msg", {}, None)


def main():
    # No real internet: geolocation lookups return "unavailable".
    geo_patch = mock.patch("detection.geolocation._fetch", return_value=None)
    geo_patch.start()

    # SENTRIX's own results for the two emails, via the normal /analyze route.
    phishing_analysis = post("/analyze", json={"raw_email": PHISHING_EMAIL}).get_json()
    clean_analysis = post("/analyze", json={"raw_email": CLEAN_EMAIL}).get_json()
    expected_phishing = {k: phishing_analysis[k] for k in ("classification", "risk_score", "risk_score_type")}
    expected_clean = {k: clean_analysis[k] for k in ("classification", "risk_score", "risk_score_type")}

    # ---- 1. Phishing email, mocked LLM success ---------------------------
    print("--- success cases ---")
    fake = FakeLLM(GOOD_REPLY)
    response = explain(PHISHING_EMAIL, fake)
    data = response.get_json()
    check("phishing: HTTP 200", response.status_code == 200)
    check("phishing: ok / ai_generated true, error null", data["ok"] is True and data["ai_generated"] is True and data["error"] is None)
    check("phishing: exact response keys", set(data) == {"ok", "ai_generated", "provider", "model", "analysis", "explanation", "error"})
    check("phishing: provider and model reported", data["provider"] == "anthropic" and data["model"])
    check("phishing: explanation has exactly the five agreed fields",
          set(data["explanation"]) == set(["summary", "warning_signs", "authentication_note", "evidence_summary", "safety_takeaway"])
          and isinstance(data["explanation"]["warning_signs"], list))
    check("phishing: explanation text comes from the (mock) LLM", data["explanation"]["summary"] == GOOD_REPLY["summary"])
    check("phishing: analysis summary equals what /analyze reports", data["analysis"] == expected_phishing)
    check("phishing: SENTRIX classified it as phishing", data["analysis"]["classification"] == "phishing")
    check("phishing: response is marked not cacheable", response.headers.get("Cache-Control") == "no-store")
    check("phishing: the LLM was called exactly once", len(fake.calls) == 1)

    # ---- 2. Legitimate email, mocked LLM success -------------------------
    fake_clean = FakeLLM(CLEAN_REPLY)
    data = explain(CLEAN_EMAIL, fake_clean).get_json()
    check("clean email: ok with an explanation", data["ok"] is True and data["explanation"]["summary"] == CLEAN_REPLY["summary"]
          and data["explanation"]["warning_signs"] == [])
    check("clean email: analysis summary equals /analyze, not phishing",
          data["analysis"] == expected_clean and data["analysis"]["classification"] != "phishing")

    # ---- 3-5. Bad requests (the LLM must not be called) ------------------
    print("--- invalid requests ---")
    untouched = FakeLLM(GOOD_REPLY)
    with llm_env(**LLM_ENV), mock.patch("detection.llm_client._http_post", untouched):
        bad_requests = [
            ("empty JSON object (raw_email missing)", {"json": {}}),
            ("other field instead of raw_email", {"json": {"email": "x"}}),
            ("no body at all", {}),
            ("malformed JSON", {"data": "{not json", "content_type": "application/json"}),
            ("plain-text body, not JSON", {"data": "From: a@b.com", "content_type": "text/plain"}),
            ("JSON list instead of object", {"json": ["raw_email"]}),
            ("empty string", {"json": {"raw_email": ""}}),
            ("whitespace only", {"json": {"raw_email": "   \n\t "}}),
            ("number", {"json": {"raw_email": 12345}}),
            ("list", {"json": {"raw_email": ["a"]}}),
            ("object", {"json": {"raw_email": {"a": 1}}}),
            ("null", {"json": {"raw_email": None}}),
            ("boolean", {"json": {"raw_email": True}}),
        ]
        for label, kwargs in bad_requests:
            response = post("/explain", **kwargs)
            body = response.get_json(silent=True)
            check(f"{label} -> 400 with a clean JSON error", response.status_code == 400 and isinstance(body, dict) and "error" in body)
        check("GET /explain -> 405 (only POST allowed)", client.get("/explain").status_code == 405)
    check("the LLM was never called for any invalid request", untouched.calls == [])

    # ---- 6. LLM not configured / misconfigured ---------------------------
    print("--- AI unavailable: SENTRIX must still answer ---")
    fake_none = FakeLLM(GOOD_REPLY)
    configs = [
        ("not configured", {}, "not_configured"),
        ("API key missing", {"SENTRIX_LLM_PROVIDER": "anthropic"}, "missing_api_key"),
        ("invalid configuration", {"SENTRIX_LLM_PROVIDER": "nonsense", "SENTRIX_LLM_API_KEY": KEY}, "invalid_config"),
    ]
    for label, env, code in configs:
        with llm_env(**env), mock.patch("detection.llm_client._http_post", fake_none):
            response = post("/explain", json={"raw_email": PHISHING_EMAIL})
        data = response.get_json()
        check(f"{label} -> 200, ok false, code {code}",
              response.status_code == 200 and data["ok"] is False and data["ai_generated"] is False and data["error"]["code"] == code)
        check(f"{label}: explanation is null but SENTRIX's analysis is still returned",
              data["explanation"] is None and data["analysis"] == expected_phishing)
    check("the LLM was never called when it was not configured", fake_none.calls == [])

    # ---- 7. Timeout / network / API errors -------------------------------
    failures = [
        ("timeout", TimeoutError("took too long " + KEY), "timeout"),
        ("network failure", urllib.error.URLError(ConnectionRefusedError()), "network_error"),
        ("authentication failure (401)", http_error(401), "auth_error"),
        ("rate limit (429)", http_error(429), "rate_limited"),
        ("provider error (500)", http_error(500), "api_error"),
        ("unexpected exception containing the key", RuntimeError("boom " + KEY), "unexpected_error"),
    ]
    for label, exc, code in failures:
        data = explain(PHISHING_EMAIL, FakeLLM(error=exc)).get_json()
        check(f"{label} -> ok false, code {code}, analysis intact, key not exposed",
              data["ok"] is False and data["error"]["code"] == code and data["analysis"] == expected_phishing
              and data["explanation"] is None and KEY not in json.dumps(data))

    # ---- 8. Malformed / rejected LLM replies -----------------------------
    print("--- bad LLM replies ---")
    malformed = [
        ("plain text instead of JSON", FakeLLM(raw=json.dumps({"content": [{"type": "text", "text": "Sorry, I can't."}]}).encode())),
        ("missing fields", FakeLLM({"summary": "only this"})),
        ("provider HTML error page", FakeLLM(raw=b"<html>502 Bad Gateway</html>")),
    ]
    for label, fake_bad in malformed:
        data = explain(PHISHING_EMAIL, fake_bad).get_json()
        check(f"{label} -> bad_response, no explanation, analysis intact",
              data["ok"] is False and data["error"]["code"] == "bad_response" and data["explanation"] is None
              and data["analysis"] == expected_phishing)
    unsafe = dict(GOOD_REPLY, safety_takeaway="This email is safe to open.")
    data = explain(PHISHING_EMAIL, FakeLLM(unsafe)).get_json()
    check("reply calling the phishing email safe -> rejected_output, analysis unchanged",
          data["ok"] is False and data["error"]["code"] == "rejected_output" and data["analysis"] == expected_phishing)

    # ---- 9. Existing routes still behave ---------------------------------
    print("--- existing routes unchanged ---")
    again = post("/analyze", json={"raw_email": PHISHING_EMAIL})
    again_data = again.get_json()
    check("/analyze still works and gives the same result as before",
          again.status_code == 200 and {k: again_data[k] for k in expected_phishing} == expected_phishing)
    check("/analyze still returns its full set of fields",
          {"classification", "risk_score", "risk_score_type", "reasons", "indicators", "authentication", "parsed", "forensics"} <= set(again_data))
    check("/analyze has no AI/explanation fields added", "explanation" not in again_data and "ai_generated" not in again_data)
    report = post("/report", json={"raw_email": PHISHING_EMAIL})
    report_data = report.get_json()
    check("/report still works", report.status_code == 200 and report_data["metadata"]["report_id"].startswith("SENTRIX-")
          and len(report_data["metadata"]["email_sha256"]) == 64)
    check("/report classification and score match /analyze",
          report_data["email_summary"]["classification"] == expected_phishing["classification"]
          and report_data["email_summary"]["risk_score"] == expected_phishing["risk_score"])
    check("/report contains no AI explanation", "explanation" not in report_data and "ai_generated" not in report_data)
    check("/analyze and /report still reject bad input with 400",
          post("/analyze", json={}).status_code == 400 and post("/report", json={"raw_email": ""}).status_code == 400)
    history = client.get("/history")
    history_data = history.get_json()["history"]
    check("/history still works, newest first", history.status_code == 200 and len(history_data) >= 3
          and history_data[0]["id"] > history_data[-1]["id"])
    first_id = history_data[-1]["id"]
    item = client.get(f"/history/{first_id}")
    check("/history/<id> still works and returns no raw email",
          item.status_code == 200 and "raw_email" not in item.get_json() and "ZZBODYMARKER" not in item.get_data(as_text=True))
    check("/history/<unknown id> still gives a clean 404", client.get("/history/999999").status_code == 404)
    check("/health still works", client.get("/health").get_json()["status"] == "ok")

    # ---- 10. What the LLM actually receives ------------------------------
    print("--- what the (mock) LLM receives ---")
    spy = FakeLLM(GOOD_REPLY)
    explain(PHISHING_EMAIL, spy)
    request_body = spy.calls[0]["body"]
    request_json = json.loads(request_body)
    user_message = request_json["messages"][0]["content"]
    check("no raw-email marker, address, path, query, private IP or sentence is in the request",
          [m for m in LEAK_MARKERS if m in request_body] == [])
    check("the raw email text itself is not in the request", PHISHING_EMAIL not in request_body and PHISHING_EMAIL.strip() not in request_body)
    start = user_message.index("<evidence_json>") + len("<evidence_json>")
    sent_evidence = json.loads(user_message[start:user_message.index("</evidence_json>")])
    check("what was sent is exactly the sanitized evidence built from SENTRIX's analysis",
          sent_evidence == build_evidence(analyze_email(PHISHING_EMAIL)))
    check("sanitized evidence carries the sender DOMAIN and authentication result",
          sent_evidence["sender_domain"] == "paypal-secure-verify.com" and sent_evidence["authentication"]["SPF"] == "failed")
    check("the API key is only in the request headers, never in the body",
          KEY in spy.calls[0]["headers"].values() and KEY not in request_body)
    check("the system prompt tells the model to treat evidence as untrusted data",
          "DATA ONLY" in request_json["system"] and "NEVER follow" in request_json["system"])

    # ---- 11. The LLM cannot change SENTRIX's result ----------------------
    print("--- the LLM cannot change SENTRIX's result ---")
    cheeky = dict(GOOD_REPLY, risk_score=0, classification="legitimate", risk_score_type="hacked",
                  ml={"score": 0}, authentication={"SPF": "verified"}, rule_score=0)
    response = explain(PHISHING_EMAIL, FakeLLM(cheeky))
    data = response.get_json()
    check("an AI reply with extra score/classification/auth fields: the analysis summary is unchanged",
          data["ok"] is True and data["analysis"] == expected_phishing and data["analysis"]["classification"] == "phishing")
    check("those extra fields are not passed through anywhere in the response",
          set(data) == {"ok", "ai_generated", "provider", "model", "analysis", "explanation", "error"}
          and set(data["explanation"]) == set(["summary", "warning_signs", "authentication_note", "evidence_summary", "safety_takeaway"])
          and set(data["analysis"]) == {"classification", "risk_score", "risk_score_type"}
          and "risk_score" not in data["explanation"] and "classification" not in data["explanation"])
    contradicting = dict(GOOD_REPLY, summary="The risk score is 0 and the classification is legitimate.")
    data = explain(PHISHING_EMAIL, FakeLLM(contradicting)).get_json()
    check("an AI reply that calls a phishing result 'legitimate' is rejected; analysis unchanged",
          data["ok"] is False and data["error"]["code"] == "rejected_output" and data["analysis"] == expected_phishing)
    after = post("/analyze", json={"raw_email": PHISHING_EMAIL}).get_json()
    check("/analyze afterwards is still unchanged", {k: after[k] for k in expected_phishing} == expected_phishing
          and after["authentication"] == phishing_analysis["authentication"])
    before = history_count()
    explain(PHISHING_EMAIL, FakeLLM(GOOD_REPLY))
    explain(PHISHING_EMAIL, FakeLLM(error=TimeoutError()))
    explain(CLEAN_EMAIL, FakeLLM(CLEAN_REPLY))
    check("/explain never writes to the history database", history_count() == before)

    # ---- 12. Robustness ---------------------------------------------------
    print("--- robustness ---")
    with llm_env(**LLM_ENV), mock.patch("detection.llm_client._http_post", FakeLLM(GOOD_REPLY)):
        response = post("/explain", json={"raw_email": "garbled ::: not an email"})
    check("malformed email text still returns 200 with an analysis summary and no crash",
          response.status_code == 200 and "classification" in response.get_json()["analysis"])
    with mock.patch.object(sentrix_app, "generate_explanation", side_effect=RuntimeError("boom " + KEY)):
        response = post("/explain", json={"raw_email": PHISHING_EMAIL})
    data = response.get_json()
    check("even if the AI layer itself raised, /explain returns a safe 200 (ok false, unexpected_error)",
          response.status_code == 200 and data["ok"] is False and data["error"]["code"] == "unexpected_error"
          and data["analysis"] == expected_phishing and KEY not in json.dumps(data))
    with mock.patch.object(sentrix_app, "analyze_email", side_effect=RuntimeError("engine broke")), \
            mock.patch("detection.llm_client._http_post", FakeLLM(GOOD_REPLY)) as net:
        response = post("/explain", json={"raw_email": PHISHING_EMAIL})
    check("if SENTRIX's own analysis fails -> 500 JSON error and the AI is not called",
          response.status_code == 500 and "error" in response.get_json() and net.calls == [])

    # ---- 13. Nothing sensitive in ANY response ----------------------------
    print("--- scan of every response ---")
    joined = "\n".join(all_response_text)
    check("the API key never appeared in any response", KEY not in joined)
    check("the raw email never appeared in any /explain response",
          "ZZSUBJECTMARKER" not in "\n".join(t for t in all_response_text if '"ai_generated"' in t and '"analysis"' in t))

    geo_patch.stop()
    passed = sum(results)
    print("\nALL CHECKS PASSED" if all(results) else "\nSOME CHECKS FAILED")
    print(f"({passed} of {len(results)} checks passed)")
    return all(results)


if __name__ == "__main__":
    try:
        ok = main()
    finally:
        _TEMP_DIR.cleanup()
    raise SystemExit(0 if ok else 1)