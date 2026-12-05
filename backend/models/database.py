"""
Sentrix Backend - Database Layer

Handles the SQLite database connection and schema setup.

Why SQLite: it's a single file (backend/data/sentrix.db) with no separate
server process to install or configure - ideal for a solo/student project
at this stage. If Sentrix ever needed a more powerful database later, the
SQL skills here would transfer directly to something like PostgreSQL.

Stage 2 scope: just the database foundation - one table to store analyzed
emails, a connection helper, and an init function.

Stage 8 (Analysis History) adds:
  - one new column, email_sha256, added to the EXISTING 'analyses' table
    with a safe migration (no data is deleted or reset)
  - get_analysis_history() and get_analysis_by_id() to read saved analyses

The raw email itself is never stored - only its SHA-256 hash and the
summary metadata.
"""

import os
import sqlite3

# Build an absolute path to the database file so this works no matter
# which folder you run `python app.py` from.
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")

os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "sentrix.db")

# Safety limits for the history endpoints.
DEFAULT_HISTORY_LIMIT = 50
MAX_HISTORY_LIMIT = 100


def get_db_connection():
    """
    Opens and returns a new connection to the SQLite database.

    row_factory = sqlite3.Row means query results can be accessed like
    dictionaries (e.g. row["subject"]) instead of by numeric index, which
    is easier to read and less error-prone.

    Each function that needs the database should call this to get its own
    connection and close it when done, rather than sharing one global
    connection across requests.
    """
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def _column_exists(connection, table_name: str, column_name: str) -> bool:
    """True if `table_name` already has a column called `column_name`."""
    rows = connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    return any(row["name"] == column_name for row in rows)


def init_db():
    """
    Creates the database file and required tables if they don't already
    exist. Safe to call every time the app starts - CREATE TABLE IF NOT
    EXISTS does nothing if the table is already there, so this never
    wipes existing data.

    Table: analyses
      id             - unique identifier for each analyzed email
      subject        - the email's subject line
      sender         - the email's "From" address
      risk_score     - numeric risk score
      classification - e.g. "phishing" / "suspicious" / "no indicators found"
      created_at     - timestamp (UTC), defaults to the moment the row is inserted
      email_sha256   - (Stage 8) SHA-256 hash of the raw email, for
                       identification. NULL for rows saved before Stage 8.
    """
    connection = get_db_connection()
    connection.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            subject TEXT,
            sender TEXT,
            risk_score REAL,
            classification TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Stage 8 migration: add the hash column only if it isn't there yet.
    # Existing rows are kept and simply get NULL in the new column.
    if not _column_exists(connection, "analyses", "email_sha256"):
        connection.execute("ALTER TABLE analyses ADD COLUMN email_sha256 TEXT")

    connection.commit()
    connection.close()


def save_analysis(
    subject: str,
    sender: str,
    risk_score: float,
    classification: str,
    email_sha256: str = None,
) -> int:
    """
    Inserts one row into the 'analyses' table after each /analyze call.

    email_sha256 is optional so older callers keep working. Only summary
    metadata and the hash are stored - never the raw email. Returns the
    new row's id.
    """
    connection = get_db_connection()
    cursor = connection.execute(
        """
        INSERT INTO analyses (subject, sender, risk_score, classification, email_sha256)
        VALUES (?, ?, ?, ?, ?)
        """,
        (subject, sender, risk_score, classification, email_sha256),
    )
    connection.commit()
    new_id = cursor.lastrowid
    connection.close()
    return new_id


def _format_row(row) -> dict:
    """
    Turns a database row into a clean dict for the API:
      - risk_score: the column is REAL, so 67 is stored as 67.0 - show 67
      - created_at: SQLite's CURRENT_TIMESTAMP is UTC like
        "2026-10-02 05:30:00"; return ISO 8601 "2026-10-02T05:30:00Z"
    """
    risk_score = row["risk_score"]
    if isinstance(risk_score, float) and risk_score.is_integer():
        risk_score = int(risk_score)

    created_at = row["created_at"]
    if isinstance(created_at, str) and " " in created_at:
        created_at = created_at.replace(" ", "T") + "Z"

    return {
        "id": row["id"],
        "subject": row["subject"],
        "sender": row["sender"],
        "risk_score": risk_score,
        "classification": row["classification"],
        "created_at": created_at,
        "email_sha256": row["email_sha256"],
    }


def get_analysis_history(limit: int = DEFAULT_HISTORY_LIMIT) -> list:
    """
    Returns the most recent saved analyses, newest first.
    `limit` is clamped to 1..MAX_HISTORY_LIMIT. Sorting by id (which only
    ever increases) is more reliable than created_at, which only has
    one-second resolution.
    """
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = DEFAULT_HISTORY_LIMIT
    limit = max(1, min(limit, MAX_HISTORY_LIMIT))

    connection = get_db_connection()
    try:
        rows = connection.execute(
            """
            SELECT id, subject, sender, risk_score, classification,
                   created_at, email_sha256
            FROM analyses
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    finally:
        connection.close()
    return [_format_row(row) for row in rows]


def get_analysis_by_id(analysis_id: int):
    """Returns one saved analysis as a dict, or None if the id doesn't exist."""
    connection = get_db_connection()
    try:
        row = connection.execute(
            """
            SELECT id, subject, sender, risk_score, classification,
                   created_at, email_sha256
            FROM analyses
            WHERE id = ?
            """,
            (analysis_id,),
        ).fetchone()
    finally:
        connection.close()
    return _format_row(row) if row else None