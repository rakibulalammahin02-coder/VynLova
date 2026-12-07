import hashlib
import json
import re
import uuid


def _hash_password(password: str, salt: str, iterations: int = 100000) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
        dklen=32,
    )
    return f"{salt}:{dk.hex()}"


def _format_serial_profile_id(row_id: int) -> str:
    return str(int(row_id)).zfill(10)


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


async def _parse_json_body(request):
    if hasattr(request, "json"):
        parsed = request.json()
        return await parsed if hasattr(parsed, "__await__") else parsed
    if hasattr(request, "body"):
        raw = request.body
        if isinstance(raw, (bytes, bytearray)):
            return json.loads(raw.decode("utf-8"))
        if isinstance(raw, str):
            return json.loads(raw)
    return {}


async def _get_db(env):
    if env is not None and hasattr(env, "vynlova_DB") and env.vynlova_DB is not None:
        return env.vynlova_DB
    return None


async def _find_existing_username(db, username: str):
    stmt = db.prepare("SELECT id FROM profiles WHERE username = ?").bind(username)
    res = stmt.first()
    return await res if hasattr(res, "__await__") else res


async def _insert_profile(db, temp_id: str, username: str, full_name: str, pass_hash: str):
    stmt = db.prepare(
        "INSERT INTO profiles (profile_id, username, full_name, pass_hash, profile_image, role) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(temp_id, username, full_name, pass_hash, "", "user")
    res = stmt.run()
    return await res if hasattr(res, "__await__") else res


async def _update_serial_profile_id(db, profile_id: str, row_id: int):
    stmt = db.prepare("UPDATE profiles SET profile_id = ? WHERE id = ?").bind(profile_id, row_id)
    res = stmt.run()
    return await res if hasattr(res, "__await__") else res


async def on_request(request, env=None):
    method = getattr(request, "method", "POST").upper()
    if method != "POST":
        return _json_response({"ok": False, "error": "Method not allowed. Use POST."}, 405)

    try:
        body = await _parse_json_body(request)
    except Exception:
        return _json_response({"ok": False, "error": "Invalid JSON payload."}, 400)

    if not isinstance(body, dict):
        return _json_response({"ok": False, "error": "Invalid request body."}, 400)

    full_name = str(body.get("full_name") or body.get("fullName") or "").strip()
    username = str(body.get("username") or "").strip().lower()
    password = body.get("password")

    if not full_name or not username or not isinstance(password, str) or not password:
        return _json_response(
            {"ok": False, "error": "Full name, username, and password are required."},
            400,
        )

    if not re.match(r"^[a-z0-9_]{3,24}$", username):
        return _json_response(
            {
                "ok": False,
                "error": "Username must be 3-24 chars (lowercase letters, numbers, underscore).",
            },
            400,
        )

    if len(password) < 6:
        return _json_response(
            {"ok": False, "error": "Password must be at least 6 characters."},
            400,
        )

    db = await _get_db(env)
    if db is None:
        return _json_response(
            {"ok": False, "error": "Database binding vynlova_DB is not available."},
            500,
        )

    try:
        existing = await _find_existing_username(db, username)
        if existing:
            return _json_response(
                {"ok": False, "error": "Username already exists."},
                409,
            )

        salt = str(uuid.uuid4())
        pass_hash = _hash_password(password, salt)
        temp_id = f"TMP-{uuid.uuid4()}"

        insert_res = await _insert_profile(db, temp_id, username, full_name, pass_hash)
        meta = getattr(insert_res, "meta", None)
        if hasattr(meta, "to_py"):
            meta = meta.to_py()
        row_id = (meta or {}).get("last_row_id")

        if not row_id:
            return _json_response(
                {"ok": False, "error": "Failed to generate serial profile ID."},
                500,
            )

        profile_id = _format_serial_profile_id(row_id)
        await _update_serial_profile_id(db, profile_id, row_id)

        return _json_response(
            {
                "ok": True,
                "role": "user",
                "user": {
                    "profile_id": profile_id,
                    "username": username,
                    "full_name": full_name,
                    "profile_image": "",
                    "role": "user",
                },
            },
            201,
        )
    except Exception:
        return _json_response(
            {"ok": False, "error": "Server error while saving signup data."},
            500,
        )
