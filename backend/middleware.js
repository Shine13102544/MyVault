import rateLimit from "express-rate-limit";
import { DbStore } from "./ratelimit-store.js";
import { sessionHash, nowIso, hmac, subkey, makeId, apiTokenHash } from "./security.js";

export function cookieOptions(cfg) {
  return { httpOnly: true, secure: cfg.isProd, sameSite: "strict", path: "/", maxAge: cfg.sessionMs };
}

export function shortUserAgent(ua = "") {
  const browser = /Edg\//.test(ua) ? "Edge" : /Firefox\//.test(ua) ? "Firefox" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "อื่น ๆ";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return [browser, os].filter(Boolean).join(" บน ");
}

export function ipFingerprint(cfg, req) {
  return hmac(subkey(cfg.pepper, "ip"), req.ip || "unknown").slice(0, 12);
}

/** Best-effort audit trail. Never throws, never records secrets, stores only a keyed hash of the IP. */
export async function logActivity(db, cfg, req, userId, action, targetId = null, extra = {}) {
  try {
    const meta = JSON.stringify({ ip: ipFingerprint(cfg, req), ua: shortUserAgent(req.get("user-agent") || ""), ...extra });
    await db.execute({
      sql: "INSERT INTO activity_logs (id, user_id, action, target_id, created_at, meta) VALUES (?, ?, ?, ?, ?, ?)",
      args: [makeId(), userId, action, targetId, nowIso(), meta]
    });
  } catch { /* logging must never break a request */ }
}

const LAST_SEEN_THROTTLE_MS = 5 * 60 * 1000;

export function makeRequireAuth(db, cfg) {
  return async function requireAuth(req, res, next) {
    try {
      const bearer = req.get("authorization");
      if (bearer?.startsWith("Bearer mvx_")) {
        // Extension tokens: read-only, only the endpoints the extension needs, never cookies.
        const path = req.originalUrl.split("?")[0];
        if (req.method !== "GET" || !/^\/api\/(vault\/key-envelope|platforms|vault\/items|auth\/me|attachments\/[\w-]+)$/.test(path)) {
          return res.status(403).json({ error: "โทเค็นส่วนขยายใช้ได้เฉพาะการอ่านข้อมูลเข้ารหัส" });
        }
        const row = (await db.execute({
          sql: `SELECT t.id AS token_id, t.last_used_at, t.user_id, u.email FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ? LIMIT 1`,
          args: [apiTokenHash(cfg.pepper, bearer.slice(7))]
        })).rows[0];
        if (!row) return res.status(401).json({ error: "โทเค็นไม่ถูกต้องหรือถูกเพิกถอนแล้ว" });
        req.user = { id: row.user_id, email: row.email }; req.viaToken = true;
        if (!row.last_used_at || Date.now() - new Date(row.last_used_at).getTime() > LAST_SEEN_THROTTLE_MS) {
          await db.execute({ sql: "UPDATE api_tokens SET last_used_at = ? WHERE id = ?", args: [nowIso(), row.token_id] });
        }
        return next();
      }
      const token = req.cookies?.[cfg.cookieName];
      if (!token || typeof token !== "string") return res.status(401).json({ error: "กรุณาเข้าสู่ระบบอีกครั้ง" });
      const result = await db.execute({
        sql: `SELECT s.id AS session_id, s.user_id, s.expires_at, s.last_seen_at, u.email
              FROM sessions s JOIN users u ON u.id = s.user_id
              WHERE s.token_hash = ? LIMIT 1`,
        args: [sessionHash(cfg.pepper, token)]
      });
      const s = result.rows[0];
      if (!s || new Date(s.expires_at).getTime() <= Date.now()) {
        if (s) await db.execute({ sql: "DELETE FROM sessions WHERE id = ?", args: [s.session_id] });
        res.clearCookie(cfg.cookieName, cookieOptions(cfg));
        return res.status(401).json({ error: "Session หมดอายุ กรุณาเข้าสู่ระบบใหม่" });
      }
      req.user = { id: s.user_id, email: s.email };
      req.sessionId = s.session_id;
      if (Date.now() - new Date(s.last_seen_at).getTime() > LAST_SEEN_THROTTLE_MS) {
        await db.execute({ sql: "UPDATE sessions SET last_seen_at = ? WHERE id = ?", args: [nowIso(), s.session_id] });
      }
      next();
    } catch (error) { next(error); }
  };
}

/**
 * CSRF defence, in addition to SameSite=Strict cookies:
 * every state-changing request must carry a matching Origin AND our custom header.
 * A missing Origin is rejected (it used to be allowed).
 */
export function makeCsrfGuard(cfg, logger) {
  return function csrfGuard(req, res, next) {
    if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
    const origin = req.get("origin");
    if (origin !== cfg.appOrigin || req.get("x-myvault-csrf") !== "1") {
      logger?.warn({ got: origin || null, expected: cfg.appOrigin, header: req.get("x-myvault-csrf") === "1" }, "request blocked: Origin does not match APP_ORIGIN");
      const hint = origin && origin !== cfg.appOrigin ? "ที่อยู่เว็บที่เปิดอยู่ไม่ตรงกับ APP_ORIGIN ที่ตั้งไว้ในเซิร์ฟเวอร์" : "คำขอมาจากแหล่งที่ไม่อนุญาต";
      return res.status(403).json({ error: hint });
    }
    next();
  };
}

/** Rate limiter whose counters live in the database when configured (needed on serverless, where memory is per-instance). */
export function makeLimiter(cfg, db, { prefix, limit, windowMs = 15 * 60 * 1000, message }) {
  return rateLimit({ windowMs, limit, standardHeaders: "draft-7", legacyHeaders: false, message, store: cfg.rateLimitStore === "db" ? new DbStore(db, `${prefix}:`) : undefined });
}
