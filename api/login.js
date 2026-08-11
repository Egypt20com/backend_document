import { signSession } from "../lib/session.js";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  let body = req.body;
  if (typeof body === "string") {
    try {
      body = JSON.parse(body);
    } catch {
      body = {};
    }
  }
  const password = body && body.password;

  const expected = process.env.DOCS_PASSWORD;
  const secret = process.env.SESSION_SECRET;
  if (!expected || !secret) {
    res.status(500).json({ error: "Server not configured" });
    return;
  }

  if (typeof password !== "string" || password !== expected) {
    res.status(401).json({ error: "Invalid password" });
    return;
  }

  const eightHoursMs = 8 * 60 * 60 * 1000;
  const expiry = Date.now() + eightHoursMs;
  const token = await signSession(secret, expiry);

  res.setHeader(
    "Set-Cookie",
    `docs_session=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${eightHoursMs / 1000}`
  );
  res.status(200).json({ ok: true });
}
