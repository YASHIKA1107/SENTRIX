"""
Sentrix Backend - Flask Application Entry Point

This is the single "front door" for the Sentrix backend. The React frontend
talks to this server over HTTP; this server will eventually coordinate the
detection, geolocation, and forensics modules (added in later stages).

Stage 1 scope: just get the server running with a health-check endpoint,
so we can confirm frontend <-> backend communication works before adding
any real logic.
"""

from flask import Flask, jsonify
from flask_cors import CORS

from models.database import get_db_connection, init_db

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


if __name__ == "__main__":
    # debug=True gives auto-reload on code changes and detailed error pages
    # during development. This should be turned off before any real deployment.
    app.run(debug=True, port=5000)