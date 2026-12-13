import { Router } from "express";
import crypto from "node:crypto";
import { hashPassword, verifyPassword } from "../passhash.js";
import { generateAuthenticationOptions, verifyAuthenticationResponse } from "@simplewebauthn/server";
import { parse, loginBody, twoFaLoginBody, passkeyLoginOptionsBody, passkeyLoginVerifyBody } from "../validation.js";
import { makeId, nowIso, sessionHash, signChallenge, verifyChallenge, openSecret, hashBackupCode, signPayload, verifyPayload } from "../security.js";
import { verifyTotp } from "../totp.js";
import { cookieOptions, logActivity, ipFingerprint, makeLimiter } from "../middleware.js";

const LOCKOUT_FAILS = 10;
const LOCKOUT_WINDOW_MS = 15 * 60 * 1000;

export function authRoutes({ db, cfg, requireAuth, dummyHash }) {
  const r = Router();
  const tooMany = { error: "ลองเข้าสู่ระบบหลายครั้งเกินไป กรุณารอสักครู่" };
  const limiter = makeLimiter(cfg, db, { prefix: "auth", limit: 12, message: tooMany });

  async function recentFailures(userId) {
    const since = new Date(Date.now() - LOCKOUT_WINDOW_MS).toISOString();
    const res = await db.execute({
      sql: "SELECT COUNT(*) AS n FROM activity_logs WHERE user_id = ? AND action IN ('login_fail','login_2fa_fail') AND created_at > ?",
      args: [userId, since]
    });
    return Number(res.rows[0].n);
  }

  async function startSession(req, res, user) {
    const raw = crypto.randomBytes(32).toString("base64url");
    const created = nowIso();
    await db.execute({
      sql: "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)",
      args: [makeId(), user.id, sessionHash(cfg.pepper, raw), created, new Date(Date.now() + cfg.sessionMs).toISOString(), created]
    });
    // A login from a fingerprint we have never seen (but after at least one earlier login) is flagged in the activity log.
    const fp = ipFingerprint(cfg, req);
    const seen = await db.execute({
      sql: `SELECT
              SUM(CASE WHEN meta LIKE ? THEN 1 ELSE 0 END) AS same,
              COUNT(*) AS total
            FROM activity_logs WHERE user_id = ? AND action = 'login_ok'`,
      args: [`%"ip":"${fp}"%`, user.id]
    });
    const { same, total } = seen.rows[0];
    await logActivity(db, cfg, req, user.id, "login_ok", null, Number(total) > 0 && Number(same) === 0 ? { newDevice: true } : {});
    res.cookie(cfg.cookieName, raw, cookieOptions(cfg));
    res.json({ ok: true, user: { email: user.email } });
  }

  r.post("/login", limiter, async (req, res, next) => {
    try {
      const body = parse(loginBody, req.body, res); if (!body) return;
      const row = (await db.execute({ sql: "SELECT id, email, login_password_hash, totp_enabled FROM users WHERE email = ? LIMIT 1", args: [body.email] })).rows[0];
      if (row && await recentFailures(row.id) >= LOCKOUT_FAILS) return res.status(429).json(tooMany);
      // Always run one Argon2 verification so response time does not reveal whether the email exists.
      const ok = await verifyPassword(row ? row.login_password_hash : dummyHash, body.password).catch(() => false);
      if (!row || !ok) {
        if (row) await logActivity(db, cfg, req, row.id, "login_fail");
        return res.status(401).json({ error: "อีเมลหรือรหัสผ่านไม่ถูกต้อง" });
      }
      const passkeys = Number((await db.execute({ sql: "SELECT COUNT(*) AS n FROM passkeys WHERE user_id = ?", args: [row.id] })).rows[0].n);
      if (Number(row.totp_enabled) === 1 || passkeys > 0) {
        return res.json({ ok: true, needs2fa: true, challenge: signChallenge(cfg.pepper, row.id), methods: { totp: Number(row.totp_enabled) === 1, passkey: passkeys > 0 } });
      }
      await startSession(req, res, row);
    } catch (e) { next(e); }
  });

  r.post("/login/2fa", limiter, async (req, res, next) => {
    try {
      const body = parse(twoFaLoginBody, req.body, res); if (!body) return;
      const userId = verifyChallenge(cfg.pepper, body.challenge);
      if (!userId) return res.status(401).json({ error: "หมดเวลายืนยัน กรุณาเข้าสู่ระบบใหม่" });
      const u = (await db.execute({ sql: "SELECT id, email, totp_secret_enc, totp_enabled, totp_last_step, totp_backup_hashes FROM users WHERE id = ?", args: [userId] })).rows[0];
      if (!u || Number(u.totp_enabled) !== 1) return res.status(401).json({ error: "บัญชีนี้ยืนยันตัวตนด้วย Passkey เท่านั้น" });
      if (await recentFailures(u.id) >= LOCKOUT_FAILS) return res.status(429).json(tooMany);

      let ok = false;
      const step = verifyTotp(openSecret(cfg.pepper, u.totp_secret_enc), body.code);
      if (step !== null && step > Number(u.totp_last_step)) { // reject replays of an already-used code
        await db.execute({ sql: "UPDATE users SET totp_last_step = ? WHERE id = ?", args: [step, u.id] });
        ok = true;
      } else if (/^[a-f0-9]{5}-?[a-f0-9]{5}$/i.test(body.code)) {
        const hashes = JSON.parse(u.totp_backup_hashes || "[]");
        const h = hashBackupCode(cfg.pepper, body.code);
        if (hashes.includes(h)) {
          await db.execute({ sql: "UPDATE users SET totp_backup_hashes = ? WHERE id = ?", args: [JSON.stringify(hashes.filter(x => x !== h)), u.id] });
          await logActivity(db, cfg, req, u.id, "backup_code_used");
          ok = true;
        }
      }
      if (!ok) {
        await logActivity(db, cfg, req, u.id, "login_2fa_fail");
        return res.status(401).json({ error: "รหัสยืนยันไม่ถูกต้อง" });
      }
      await startSession(req, res, u);
    } catch (e) { next(e); }
  });

  // ---- passkey as second factor ----
  r.post("/login/passkey/options", limiter, async (req, res, next) => {
    try {
      const b = parse(passkeyLoginOptionsBody, req.body, res); if (!b) return;
      const userId = verifyChallenge(cfg.pepper, b.challenge);
      if (!userId) return res.status(401).json({ error: "หมดเวลายืนยัน กรุณาเข้าสู่ระบบใหม่" });
      const keys = (await db.execute({ sql: "SELECT credential_id, transports FROM passkeys WHERE user_id = ?", args: [userId] })).rows;
      if (!keys.length) return res.status(400).json({ error: "ไม่พบ Passkey" });
      const options = await generateAuthenticationOptions({
        rpID: cfg.rpId, userVerification: "preferred",
        allowCredentials: keys.map(k => ({ id: k.credential_id, transports: k.transports ? JSON.parse(k.transports) : undefined }))
      });
      res.json({ ok: true, options, token: signPayload(cfg.pepper, "webauthn-auth", { c: options.challenge, u: userId }) });
    } catch (e) { next(e); }
  });

  r.post("/login/passkey/verify", limiter, async (req, res, next) => {
    try {
      const b = parse(passkeyLoginVerifyBody, req.body, res); if (!b) return;
      const userId = verifyChallenge(cfg.pepper, b.challenge);
      const t = verifyPayload(cfg.pepper, "webauthn-auth", b.token);
      if (!userId || !t || t.u !== userId) return res.status(401).json({ error: "หมดเวลายืนยัน กรุณาเข้าสู่ระบบใหม่" });
      const key = (await db.execute({ sql: "SELECT * FROM passkeys WHERE user_id = ? AND credential_id = ?", args: [userId, String(b.response.id)] })).rows[0];
      if (!key) return res.status(401).json({ error: "Passkey ไม่ถูกต้อง" });
      let verification;
      try {
        verification = await verifyAuthenticationResponse({
          response: b.response, expectedChallenge: t.c, expectedOrigin: cfg.appOrigin, expectedRPID: cfg.rpId, requireUserVerification: false,
          credential: { id: key.credential_id, publicKey: Buffer.from(key.public_key, "base64url"), counter: Number(key.counter), transports: key.transports ? JSON.parse(key.transports) : undefined }
        });
      } catch { verification = { verified: false }; }
      if (!verification.verified) { await logActivity(db, cfg, req, userId, "login_2fa_fail"); return res.status(401).json({ error: "ยืนยัน Passkey ไม่สำเร็จ" }); }
      await db.execute({ sql: "UPDATE passkeys SET counter = ?, last_used_at = ? WHERE id = ?", args: [verification.authenticationInfo.newCounter, nowIso(), key.id] });
      const u = (await db.execute({ sql: "SELECT id, email FROM users WHERE id = ?", args: [userId] })).rows[0];
      await startSession(req, res, u);
    } catch (e) { next(e); }
  });

  r.post("/logout", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM sessions WHERE id = ?", args: [req.sessionId] });
      await logActivity(db, cfg, req, req.user.id, "logout");
      res.clearCookie(cfg.cookieName, cookieOptions(cfg));
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.post("/logout-all", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM sessions WHERE user_id = ?", args: [req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "logout_all");
      res.clearCookie(cfg.cookieName, cookieOptions(cfg));
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.get("/me", requireAuth, async (req, res, next) => {
    try {
      const u = (await db.execute({
        sql: `SELECT email, created_at, totp_enabled, recovery_wrapped_key, last_backup_at, totp_backup_hashes,
                (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = users.id) AS passkeys FROM users WHERE id = ?`,
        args: [req.user.id]
      })).rows[0];
      res.json({ ok: true, user: {
        email: u.email, createdAt: u.created_at,
        totpEnabled: Number(u.totp_enabled) === 1,
        hasRecovery: !!u.recovery_wrapped_key,
        lastBackupAt: u.last_backup_at || null,
        backupCodesLeft: JSON.parse(u.totp_backup_hashes || "[]").length, passkeyCount: Number(u.passkeys)
      }});
    } catch (e) { next(e); }
  });

  return r;
}
