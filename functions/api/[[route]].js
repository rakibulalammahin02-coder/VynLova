async function hashPassword(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(salt),
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  const hashArray = Array.from(new Uint8Array(derivedBits));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    },
  });
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  if (!env.vynlova_DB) {
    return jsonResponse(
      { ok: false, error: "Database binding vynlova_DB is not configured." },
      500
    );
  }

  if (request.method === "POST" && path === "/api/signup") {
    try {
      const body = await request.json();
      const username = (body.username || "").trim();
      const email = (body.email || "").trim().toLowerCase();
      const password = body.password || "";

      if (!username || !email || !password) {
        return jsonResponse(
          { ok: false, error: "Username, email, and password are required." },
          400
        );
      }

      if (password.length < 6) {
        return jsonResponse(
          { ok: false, error: "Password must be at least 6 characters." },
          400
        );
      }

      const existing = await env.vynlova_DB
        .prepare("SELECT id FROM users WHERE email = ? OR username = ?")
        .bind(email, username)
        .first();

      if (existing) {
        return jsonResponse(
          { ok: false, error: "Email or username already exists." },
          409
        );
      }

      const salt = crypto.randomUUID();
      const hash = await hashPassword(password, salt);
      const storedHash = `${salt}:${hash}`;

      const insertUser = await env.vynlova_DB
        .prepare(
          "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)"
        )
        .bind(username, email, storedHash)
        .run();

      const userId = insertUser.meta?.last_row_id;

      if (userId) {
        await env.vynlova_DB
          .prepare(
            "INSERT INTO profiles (user_id, display_name) VALUES (?, ?)"
          )
          .bind(userId, username)
          .run();
      }

      return jsonResponse({
        ok: true,
        user: {
          id: userId,
          username,
          email,
        },
      });
    } catch (err) {
      return jsonResponse(
        { ok: false, error: "Server error during sign up." },
        500
      );
    }
  }

  if (request.method === "POST" && path === "/api/login") {
    try {
      const body = await request.json();
      const email = (body.email || "").trim().toLowerCase();
      const password = body.password || "";

      if (!email || !password) {
        return jsonResponse(
          { ok: false, error: "Email and password are required." },
          400
        );
      }

      const user = await env.vynlova_DB
        .prepare(
          "SELECT id, username, email, password_hash FROM users WHERE email = ?"
        )
        .bind(email)
        .first();

      if (!user || !user.password_hash || !user.password_hash.includes(":")) {
        return jsonResponse(
          { ok: false, error: "Invalid email or password." },
          401
        );
      }

      const [salt, originalHash] = user.password_hash.split(":");
      const computedHash = await hashPassword(password, salt);

      if (computedHash !== originalHash) {
        return jsonResponse(
          { ok: false, error: "Invalid email or password." },
          401
        );
      }

      return jsonResponse({
        ok: true,
        user: {
          id: user.id,
          username: user.username,
          email: user.email,
        },
      });
    } catch (err) {
      return jsonResponse(
        { ok: false, error: "Server error during sign in." },
        500
      );
    }
  }

  return jsonResponse({ ok: false, error: "Route not found." }, 404);
}
