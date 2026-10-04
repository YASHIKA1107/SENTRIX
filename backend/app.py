"""
Sentrix Backend - Flask Application Entry Point

This is the single "front door" for the Sentrix backend. The React frontend
talks to this server over HTTP; this server will eventually coordinate the
detection, geolocation, and forensics modules (added in later stages).

Stage 1 scope: just get the server running with a health-check endpoint,
so we can confirm frontend <-> backend communication works before adding
any real logic.
"""

from flask import Flask, jsonify, request
from flask_cors import CORS

from models.database import (
    get_analysis_by_id,
    get_analysis_history,
    get_db_connection,
    init_db,
    save_analysis,
)
from detection.engine import analyze_email
from detection.report import build_report, compute_email_hash
from detection.explainer import build_evidence
from detection.llm_client import ERROR_MESSAGES, generate_explanation

app = Flask(__name__)

# CORS (Cross-Origin Resource Sharing) lets the frontend, which runs on a
# different port (e.g. http://localhost:5173) during development, make
# requests to this backend (e.g. http://localhost:5000) without the browser
# blocking them for security reasons.
CORS(app)

# Ensure the database file and its tables exist before the app starts
# handling requests. This runs once, when app.py is executed - see
# models/database.py for what it actually creates.
init_db()


@app.route("/health", methods=["GET"])
def health_check():
    """
    Simple health-check endpoint.

    Purpose: lets us (and later, the frontend) verify the backend is running
    and reachable, before any real analysis endpoints exist. Returns a small
    JSON payload rather than just "OK" so it's easy to extend later (e.g.
    adding a database connectivity check).
    """
    return jsonify({
        "status": "ok",
        "service": "sentrix-backend"
    })


@app.route("/db-check", methods=["GET"])
def db_check():
    """
    Database health-check endpoint.

    Purpose: confirms the backend can actually connect to the SQLite
    database and query the 'analyses' table - separate from /health, which
    only confirms the Flask server itself is running. Returns how many
    rows currently exist (0 is expected and correct at this stage, since
    nothing writes to the table yet).
    """
    try:
        connection = get_db_connection()
        row_count = connection.execute("SELECT COUNT(*) FROM analyses").fetchone()[0]
        connection.close()
        return jsonify({
            "database": "connected",
            "table": "analyses",
            "row_count": row_count
        })
    except Exception as error:
        # If the database can't be reached or queried, report that clearly
        # rather than letting the request crash with a raw stack trace.
        return jsonify({
            "database": "error",
            "message": str(error)
        }), 500


@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Stage 3: rule-based email threat detection.

    Expects JSON body: { "raw_email": "<raw email text, headers + body>" }

    Runs the detection engine (parsing, indicator extraction, rule checks,
    scoring) and returns the structured result.

    Stage 8: after a successful analysis, a summary row (subject, sender,
    risk_score, classification, plus the SHA-256 hash of the raw email) is
    saved to the 'analyses' table and its id is returned as "history_id".
    The raw email itself is never stored. The richer reasons/indicators are
    returned in the response only.
    """
    body = request.get_json(silent=True)

    if not body or "raw_email" not in body:
        return jsonify({
            "error": "Request body must be JSON with a 'raw_email' field."
        }), 400

    raw_email = body["raw_email"]

    if not isinstance(raw_email, str) or not raw_email.strip():
        return jsonify({
            "error": "'raw_email' must be a non-empty string."
        }), 400

    try:
        result = analyze_email(raw_email)
    except Exception as error:
        # Detection should never crash the request - if something
        # unexpected goes wrong while parsing/analyzing, report it clearly
        # instead of returning a raw server error page.
        return jsonify({
            "error": "Failed to analyze the provided email.",
            "message": str(error)
        }), 500

    try:
        history_id = save_analysis(
            subject=result["parsed"]["subject"],
            sender=result["parsed"]["sender"],
            risk_score=result["risk_score"],
            classification=result["classification"],
            email_sha256=compute_email_hash(raw_email),
        )
        result["history_id"] = history_id
    except Exception as error:
        # If saving to the database fails, we still return the analysis
        # result to the caller - the analysis itself succeeded - but flag
        # that persistence failed.
        result["save_warning"] = f"Analysis succeeded but was not saved: {error}"

    return jsonify(result)


@app.route("/report", methods=["POST"])
def report():
    """
    Stage 7: forensic report / evidence package.

    Expects the same JSON body as /analyze: { "raw_email": "..." }

    Runs the SAME analysis as /analyze (engine.analyze_email - no detection
    logic is duplicated), then rearranges the result into a structured
    forensic report (see detection/report.py). The raw email itself is NOT
    included in the report - only its SHA-256 hash.

    The report is generated in memory and is NOT saved to the database, so
    calling /report does not add a row to the history.
    """
    body = request.get_json(silent=True)

    if not body or "raw_email" not in body:
        return jsonify({
            "error": "Request body must be JSON with a 'raw_email' field."
        }), 400

    raw_email = body["raw_email"]

    if not isinstance(raw_email, str) or not raw_email.strip():
        return jsonify({
            "error": "'raw_email' must be a non-empty string."
        }), 400

    try:
        analysis = analyze_email(raw_email)
        forensic_report = build_report(raw_email, analysis)
    except Exception as error:
        return jsonify({
            "error": "Failed to generate the forensic report.",
            "message": str(error)
        }), 500

    return jsonify(forensic_report)


@app.route("/explain", methods=["POST"])
def explain():
    """
    Stage 10: on-demand AI explanation of an analysis.

    Expects the same JSON body as /analyze: { "raw_email": "..." }

    How it works:
      1. Runs the SAME deterministic analysis as /analyze (analyze_email).
      2. Builds a small SANITIZED evidence summary from that result
         (detection/explainer.py): no raw email, subject, full email
         addresses, URL paths, or private/exact IPs.
      3. Sends ONLY that evidence to the language model
         (detection/llm_client.py) and gets back plain-language text.
      4. Returns the text together with a READ-ONLY summary of SENTRIX's own
         result.

    The AI only explains. Its output is never used to change the
    classification, risk score, history or reports - the "analysis" values
    below come straight from analyze_email(), and nothing from the AI reply
    is merged into them. This route does not save anything to the database.

    If the AI is not configured or fails, the reply is still HTTP 200 with
    "ok": false and a fixed, safe error code - SENTRIX's own analysis is
    unaffected (use /analyze for it). Invalid requests get the same 400
    errors as /analyze and /report.
    """
    body = request.get_json(silent=True)

    if not isinstance(body, dict) or "raw_email" not in body:
        return jsonify({
            "error": "Request body must be JSON with a 'raw_email' field."
        }), 400

    raw_email = body["raw_email"]

    if not isinstance(raw_email, str) or not raw_email.strip():
        return jsonify({
            "error": "'raw_email' must be a non-empty string."
        }), 400

    try:
        analysis = analyze_email(raw_email)
    except Exception as error:
        return jsonify({
            "error": "Failed to analyze the provided email.",
            "message": str(error)
        }), 500

    # Read-only summary of SENTRIX's own result (never taken from the AI).
    analysis_summary = {
        "classification": analysis.get("classification"),
        "risk_score": analysis.get("risk_score"),
        "risk_score_type": analysis.get("risk_score_type"),
    }

    try:
        evidence = build_evidence(analysis)       # sanitized; no raw email
        llm_result = generate_explanation(evidence)  # never raises
    except Exception:
        # These functions are written not to raise; this is a last safety net
        # so the AI side can never break the endpoint.
        llm_result = {
            "ok": False,
            "provider": None,
            "model": None,
            "explanation": None,
            "error": {
                "code": "unexpected_error",
                "message": ERROR_MESSAGES["unexpected_error"],
            },
        }

    succeeded = bool(llm_result.get("ok"))
    response = jsonify({
        "ok": succeeded,
        "ai_generated": succeeded,
        "provider": llm_result.get("provider"),
        "model": llm_result.get("model"),
        "analysis": analysis_summary,
        "explanation": llm_result.get("explanation"),
        "error": llm_result.get("error"),
    })
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/history", methods=["GET"])
def history():
    """
    Stage 8: recent saved analyses, newest first.

    Optional query parameter: ?limit=N (default 50, maximum 100).
    Only summary metadata and the email hash are returned - never the raw
    email.
    """
    limit = request.args.get("limit", default=50, type=int)

    try:
        records = get_analysis_history(limit)
    except Exception as error:
        return jsonify({
            "error": "Could not read analysis history.",
            "message": str(error)
        }), 500

    return jsonify({"history": records})


@app.route("/history/<analysis_id>", methods=["GET"])
def history_item(analysis_id):
    """
    Stage 8: one saved analysis by id. Returns a clean JSON 404 if the id
    does not exist (or is not a number).
    """
    not_found = jsonify({"error": "Analysis not found."}), 404

    if not analysis_id.isdigit():
        return not_found

    try:
        record = get_analysis_by_id(int(analysis_id))
    except Exception as error:
        return jsonify({
            "error": "Could not read the saved analysis.",
            "message": str(error)
        }), 500

    if record is None:
        return not_found

    return jsonify(record)


if __name__ == "__main__":
    # debug=True gives auto-reload on code changes and detailed error pages
    # during development. This should be turned off before any real deployment.
    app.run(debug=True, port=5000)