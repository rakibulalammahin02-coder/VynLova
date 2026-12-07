import hashlib
import json
import os
import uuid

SETUP_KEY = "m1a2h3i4n5"


def hash_password_pbkdf2(password: str, salt: str, iterations: int = 100000) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=32,
    )
    return f"{salt}:{dk.hex()}"


def _json_response(data: dict, status: int = 200):
    headers = {
        "Content-Type": "application/json",
        "Cache-Control": "no-store, no-cache, must-revalidate",
        "X-Content-Type-Options": "nosniff",
    }
    try:
        from workers import Response
        return Response(json.dumps(data), status=status, headers=headers)
    except ImportError:
        return status, headers, json.dumps(data)


async def _parse_request(request):
    method = getattr(request, "method", "POST").upper()
    headers = {}
    if hasattr(request, "headers"):
        try:
            headers = {k.lower(): v for k, v in request.headers.items()}
        except Exception:
            headers = {}

    body = {}
    if method == "POST":
        try:
            if hasattr(request, "json"):
                parsed = request.json()
                body = await parsed if hasattr(parsed, "__await__") else parsed
            elif hasattr(request, "body"):
                raw = request.body
                if isinstance(raw, (bytes, bytearray)):
                    body = json.loads(raw.decode("utf-8"))
                elif isinstance(raw, str):
                    body = json.loads(raw)
        except Exception:
            body = None
    return method, headers, body


async def on_request(request):
    method, headers, body = await _parse_request(request)

    if method != "POST":
        return _json_response({"ok": False, "error": "Method not allowed. Use POST."}, 405)

    if body is None or not isinstance(body, dict):
        return _json_response({"ok": False, "error": "Invalid JSON body."}, 400)

    provided_key = (
        headers.get("x-setup-key")
        or headers.get("x-api-key")
        or str(body.get("setup_key") or "")
    ).strip()

    if provided_key != SETUP_KEY:
        return _json_response({"ok": False, "error": "Invalid setup key."}, 401)

    password = body.get("password")
    if not isinstance(password, str) or not password:
        return _json_response({"ok": False, "error": "Password is required."}, 400)

    salt = str(body.get("salt") or uuid.uuid4()).strip()
    if not salt:
        salt = str(uuid.uuid4())

    hashed_value = hash_password_pbkdf2(password, salt)

    return _json_response(
        {
            "ok": True,
            "pass_hash": hashed_value,
            "salt": salt,
            "algorithm": "PBKDF2-HMAC-SHA256",
            "iterations": 100000,
        },
        200,
    )