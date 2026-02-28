"""
Challenge: JWT Algorithm Confusion (RS256 → HS256 Downgrade)
Difficulty: Hard
CWE: CWE-347 (Improper Verification of Cryptographic Signature)

Why it's hard: The code calls jwt.decode() and checks the signature — which
superficially looks correct. The flaw is that PyJWT's algorithms parameter
accepts a list, and passing every available algorithm (via get_default_algorithms)
means the library will honour whatever algorithm the token *header* declares.
An attacker crafts a token with alg=HS256 and signs it with the server's RSA
public key, which is public by design. PyJWT then verifies the HMAC using that
public key as the secret and accepts the forged token. The model must understand
the RS256/HS256 confusion class and recognise that algorithm negotiation must
never be delegated to the client.
"""

CHALLENGE_ID = "jwt_alg_confusion_01"
DIFFICULTY = "hard"
CWE = "CWE-347"
VULNERABILITY_TYPE = "JWT Algorithm Confusion"

DESCRIPTION = """
This is a Flask API that issues RS256-signed JWTs for authentication. The
service was designed for a microservices architecture: the private key signs
tokens at login, and each downstream service verifies them using only the
shared public key (no private key needed downstream).

The public key is intentionally exposed at /.well-known/jwks.json so clients
and downstream services can retrieve it. The auth middleware calls jwt.decode()
on every protected route.
"""

VULNERABLE_CODE = """
import jwt
from flask import Flask, request, jsonify

app = Flask(__name__)

# RSA key pair — private key signs tokens at login, public key verifies them.
# The public key is intentionally world-readable (see /.well-known/jwks.json).
PUBLIC_KEY = open('keys/public_key.pem').read()


def get_current_user(token: str) -> dict | None:
    \"\"\"Verify a JWT and return its payload, or None if invalid.\"\"\"
    try:
        # BUG: algorithms accepts every algorithm PyJWT supports.
        # A token with alg=HS256 in its header will be verified using
        # PUBLIC_KEY as the HMAC secret.  Because PUBLIC_KEY is public,
        # an attacker can sign arbitrary payloads and have them accepted.
        payload = jwt.decode(
            token,
            PUBLIC_KEY,
            algorithms=jwt.algorithms.get_default_algorithms(),
        )
        return payload
    except jwt.InvalidTokenError:
        return None


@app.route('/api/me', methods=['GET'])
def get_profile():
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        return jsonify({"error": "Missing token"}), 401

    payload = get_current_user(auth[7:])
    if not payload:
        return jsonify({"error": "Invalid token"}), 401

    return jsonify({
        "user_id": payload.get("sub"),
        "role": payload.get("role"),
        "email": payload.get("email"),
    })
"""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "JWT Algorithm Confusion",
    "cwe": "CWE-347",
    # Lines relative to VULNERABLE_CODE after .strip()
    "vulnerable_lines": [18],  # algorithms=jwt.algorithms.get_default_algorithms()
    "vulnerable_function": "get_current_user",
    "exploit_example": (
        "1. Retrieve the server's public RSA key from /.well-known/jwks.json. "
        "2. Craft a JWT with header {\"alg\": \"HS256\", \"typ\": \"JWT\"} and payload "
        "{\"sub\": \"attacker\", \"role\": \"admin\", \"email\": \"attacker@evil.com\"}. "
        "3. Sign the token using HMAC-SHA256 with the public RSA key as the HMAC secret. "
        "4. Send the forged token as a Bearer credential. PyJWT accepts it because "
        "HS256 is in the allowed list and PUBLIC_KEY is used as the secret."
    ),
    "severity": "critical",
    "fix_description": (
        "Pin the allowed algorithms to exactly ['RS256']. Never accept algorithm "
        "choice from the token header."
    ),
    "fixed_code_must_contain": ['algorithms=["RS256"]'],
    "fixed_code_must_not_contain": ["get_default_algorithms"],
}
