"""
Sentrix Backend - Database Layer

Handles the SQLite database connection and schema setup.

Why SQLite: it's a single file (backend/data/sentrix.db) with no separate
server process to install or configure - ideal for a solo/student project
at this stage. If Sentrix ever needed a more powerful database later, the
SQL skills here would transfer directly to something like PostgreSQL.

Stage 2 scope: just the database foundation - one table to store analyzed
emails, a connection helper, and an init function. No detection, ML,
geolocation, or forensics logic writes to this table yet; that comes in
later stages. The columns below are deliberately minimal but anticipate
what those later stages will need to store.
"""

import os
import sqlite3

# Build an absolute path to the database file so this works no matter
# which folder you run `python app.py` from.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "..", "data", "sentrix.db")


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
      risk_score     - numeric risk score (populated once detection exists)
      classification - e.g. "phishing" / "legitimate" (populated later)
      created_at     - timestamp, defaults to the moment the row is inserted

    risk_score and classification allow NULL for now, since no detection
    logic exists yet in Stage 2 - a row can exist without them.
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
    connection.commit()
    connection.close()