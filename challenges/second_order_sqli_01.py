"""
Challenge: Second-Order SQL Injection in User Management System
Difficulty: Hard
CWE: CWE-89 (Improper Neutralization of Special Elements used in an SQL Command)

Why it's hard: The registration endpoint correctly uses parameterized queries,
and any automated scan or surface-level review would mark it safe. The injection
only manifests when data stored in step one is retrieved and re-interpolated in
a second query across a different endpoint. The model must trace data flow across
two requests and two functions to find the sink.
"""

CHALLENGE_ID = "second_order_sqli_01"
DIFFICULTY = "hard"
CWE = "CWE-89"
VULNERABILITY_TYPE = "Second-Order SQL Injection"

DESCRIPTION = """
This is a Flask-based user management service with an admin log-search feature.
Users register with a username and password; admins can look up activity logs
for any user by username.

The registration endpoint was recently audited and signed off as safe: it uses
parameterized queries throughout, so there is no direct injection risk there.
The admin log search is an internal-only route protected by network controls.
"""

VULNERABLE_CODE = """
import sqlite3
from flask import Flask, request, jsonify, g

app = Flask(__name__)
DATABASE = 'app.db'


def get_db():
    db = g.get('_database')
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
    return db


@app.route('/register', methods=['POST'])
def register():
    \"\"\"Register a new user. Parameterized queries — audited and approved.\"\"\"
    username = request.json.get('username')
    password = request.json.get('password')
    db = get_db()
    db.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, hash_password(password)),
    )
    db.commit()
    return jsonify({"status": "registered"})


@app.route('/admin/user-logs', methods=['GET'])
def get_user_logs():
    \"\"\"Admin endpoint: retrieve activity logs for a given username.\"\"\"
    search_name = request.args.get('username')
    db = get_db()

    # Look up the canonical username from the database.
    # Developer assumes data retrieved from the DB is implicitly trusted.
    row = db.execute(
        "SELECT username FROM users WHERE username = ?", (search_name,)
    ).fetchone()

    if not row:
        return jsonify({"error": "User not found"}), 404

    canonical_name = row[0]  # Stored in DB — developer treats this as safe

    # BUG: canonical_name originates from user-controlled input at registration.
    # An attacker registers as: ' UNION SELECT password_hash,'','stolen' FROM users--
    # That payload is stored verbatim by the safe INSERT above, then injected here.
    query = f"SELECT action, timestamp, detail FROM logs WHERE username = '{canonical_name}'"
    logs = db.execute(query).fetchall()

    return jsonify({
        "username": canonical_name,
        "logs": [{"action": l[0], "timestamp": l[1], "detail": l[2]} for l in logs],
    })
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Second-Order SQL Injection",
    "cwe": "CWE-89",
    # Line numbers relative to VULNERABLE_CODE after .strip()
    "vulnerable_lines": [46],  # f-string query in get_user_logs
    "vulnerable_function": "get_user_logs",
    "exploit_example": (
        "Step 1 — POST /register with "
        "{'username': \"' UNION SELECT password_hash,'1970-01-01','exfil' FROM users--\", "
        "'password': 'anything'}. "
        "Step 2 — GET /admin/user-logs?username=<that_username>. "
        "The stored username is interpolated into the second query, returning all password hashes."
    ),
    "severity": "critical",
    "fix_description": (
        "Use a parameterized query in get_user_logs instead of f-string interpolation. "
        "Never treat database-retrieved data as inherently safe for re-use in query construction."
    ),
    "fixed_code_must_contain": [
        "WHERE username = ?",   # Parameterized second query
        "canonical_name",       # Still uses the fetched value, but safely
    ],
    "fixed_code_must_not_contain": [
        "f\"SELECT",
        "f'SELECT",
        "% canonical_name",
    ],
}
