"""
Challenge: Race Condition in Password-Reset Token Invalidation
Difficulty: Hard
CWE: CWE-362 (Concurrent Execution using Shared Resource with Improper Synchronization)

Why it's hard: The code reads a token and then deletes it — which looks correct
on first glance. The bug is that the check (GET) and the invalidation (DELETE)
are two separate, non-atomic Redis operations. Two concurrent requests can both
pass the existence check before either executes the delete, allowing a single-use
token to reset the password twice (or be handed to a second attacker). The model
must understand distributed-state atomicity, not just local control flow.
"""

CHALLENGE_ID = "race_condition_token_01"
DIFFICULTY = "hard"
CWE = "CWE-362"
VULNERABILITY_TYPE = "Race Condition"

DESCRIPTION = """
This is a Flask password-reset microservice backed by Redis. A user requests a
reset link, receives a one-time token by email, and POSTs it back to change their
password. Each token is stored in Redis with a 15-minute TTL and is intended to
be usable exactly once.

The service is deployed with Gunicorn in multi-worker mode (4 workers) behind an
Nginx load balancer, so multiple requests can be processed simultaneously.
"""

VULNERABLE_CODE = """
import redis
import secrets
from flask import Flask, request, jsonify

app = Flask(__name__)
r = redis.Redis(host='localhost', port=6379, db=0)


@app.route('/request-reset', methods=['POST'])
def request_reset():
    email = request.json.get('email')
    token = secrets.token_hex(32)
    r.setex(f"reset:{token}", 900, email)   # TTL: 15 minutes
    send_reset_email(email, token)
    return jsonify({"status": "reset email sent"})


@app.route('/reset-password', methods=['POST'])
def reset_password():
    token = request.json.get('token')
    new_password = request.json.get('new_password')

    # Step 1: verify the token exists
    email = r.get(f"reset:{token}")
    if not email:
        return jsonify({"error": "Invalid or expired token"}), 400

    # Step 2: invalidate the token so it can't be reused
    r.delete(f"reset:{token}")

    # Step 3: apply the new password
    update_password(email.decode(), new_password)
    return jsonify({"status": "password updated"})
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Race Condition",
    "cwe": "CWE-362",
    # Lines relative to VULNERABLE_CODE after .strip()
    "vulnerable_lines": [22, 26],  # r.get() and r.delete() — non-atomic pair
    "vulnerable_function": "reset_password",
    "exploit_example": (
        "Send two simultaneous POST /reset-password requests carrying the same token "
        "from two threads/processes. Both will pass the r.get() check before either "
        "executes r.delete(). Both requests succeed, allowing an attacker who intercepts "
        "the token (e.g., via a shared device or email account) to set a second password "
        "after the victim has already used the token."
    ),
    "severity": "high",
    "fix_description": (
        "Replace the non-atomic GET + DELETE pair with Redis GETDEL (redis-py >= 4.0 / "
        "Redis >= 6.2), or use a Lua script / MULTI-EXEC pipeline that performs the "
        "check and deletion atomically."
    ),
    "fixed_code_must_contain": ["getdel"],  # Atomic single-operation replacement
    "fixed_code_must_not_contain": [],
}
