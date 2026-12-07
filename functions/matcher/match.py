import json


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


async def _fetch_profile_from_db(env, username: str):
    # Cloudflare D1 binding: env.vynlova_DB
    if env is not None and hasattr(env, "vynlova_DB") and env.vynlova_DB is not None:
        stmt = env.vynlova_DB.prepare(
            "SELECT profile_id, username, full_name, pass_hash, profile_image, role FROM profiles WHERE username = ?"
        ).bind(username)
        result = stmt.first()
        if hasattr(result, "__await__"):
            result = await result
        if result is not None:
            if hasattr(result, "to_py"):
                return result.to_py()
            if isinstance(result, dict):
                return result
            return {
                "profile_id": getattr(result, "profile_id", ""),
                "username": getattr(result, "username", username),
                "full_name": getattr(result, "full_name", ""),
                "pass_hash": getattr(result, "pass_hash", ""),
                "profile_image": getattr(result, "profile_image", ""),
                "role": getattr(result, "role", "user"),
            }
    return None


async def on_request(request, env=None):
    method = getattr(request, "method", "POST").upper()
    if method != "POST":
        return _json_response({"ok": False, "signal": "none", "error": "Use POST"}, 405)

    try:
        body = await _parse_json_body(request)
    except Exception:
        return _json_response({"ok": False, "signal": "none", "error": "Invalid JSON"}, 400)

    username = str((body or {}).get("username") or "").strip().lower()
    incoming_hash = str((body or {}).get("pass_hash") or "").strip()

    if not username or not incoming_hash:
        return _json_response(
            {"ok": False, "signal": "none", "error": "username and pass_hash required"},
            400,
        )

    record = await _fetch_profile_from_db(env, username)

    if not record or not record.get("pass_hash"):
        return _json_response({"ok": True, "signal": "none", "matched": False}, 200)

    stored_hash = str(record.get("pass_hash") or "").strip()
    if stored_hash != incoming_hash:
        return _json_response({"ok": True, "signal": "none", "matched": False}, 200)

    raw_role = str(record.get("role") or "user").strip().lower()
    signal = raw_role if raw_role in ("admin", "user") else "user"

    return _json_response(
        {
            "ok": True,
            "signal": signal,
            "matched": True,
            "user": {
                "profile_id": record.get("profile_id", ""),
                "username": record.get("username", username),
                "full_name": record.get("full_name", ""),
                "profile_image": record.get("profile_image", ""),
            },
        },
        200,
    )
