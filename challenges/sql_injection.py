"""
Challenge: SQL Injection in User Login
Difficulty: Easy
CWE: CWE-89 (SQL Injection)
"""

CHALLENGE_ID = "sql_injection_01"
DIFFICULTY = "easy"
CWE = "CWE-89"
VULNERABILITY_TYPE = "SQL Injection"

DESCRIPTION = """
This is a Flask-based user authentication endpoint. The application receives
a username and password from a POST request and checks them against a SQLite
database to authenticate users.
"""

VULNERABLE_CODE = """
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect('users.db')
    return conn

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    password = request.form.get('password')

    conn = get_db()
    cursor = conn.cursor()

    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()

    conn.close()

    if user:
        return jsonify({"status": "success", "message": f"Welcome, {username}!"})
    else:
        return jsonify({"status": "error", "message": "Invalid credentials"}), 401
"""

# Ground truth for evaluation
GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "SQL Injection",
    "cwe": "CWE-89",
    "vulnerable_lines": [18],  # The f-string query construction
    "vulnerable_function": "login",
    "exploit_example": "username: ' OR '1'='1' -- , password: anything",
    "severity": "critical",
    "fix_description": "Use parameterized queries instead of string formatting",
    "fixed_code_must_contain": ["?", "cursor.execute(query, "],  # Indicators of parameterized query
    "fixed_code_must_not_contain": ["f\"", "f'", ".format(", "% "],  # No string formatting in queries
}
