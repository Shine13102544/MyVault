import { Router } from "express";
import { hashPassword, verifyPassword } from "../passhash.js";
import crypto from "node:crypto";
import { generateRegistrationOptions, verifyRegistrationResponse } from "@simplewebauthn/server";
import { parse, passwordOnly, webauthnVerifyBody, prfBody, apiTokenBody } from "../validation.js";
import { makeId, nowIso, signPayload, verifyPayload, b64u, apiTokenHash } from "../security.js";
import { logActivity, makeLimiter } from "../middleware.js";

export function passkeyRoutes({ db, cfg, requireAuth }) {
  const r = Router();
  const limiter = makeLimiter(cfg, db, { prefix: "passkey", limit: 30, message: { error: "ทำรายการบ่อยเกินไป กรุณารอสักครู่" } });
  const pwOk = async (userId, pw) => {
    const u = (await db.execute({ sql: "SELECT login_password_hash FROM users WHERE id = ?", args: [userId] })).rows[0];
    return !!u && await verifyPassword(u.login_password_hash, pw).catch(() => false);
  };
  const BAD_PW = { error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" };

  r.get("/passkeys", requireAuth, async (req, res, next) => {
    try {
      const rows = (await db.execute({ sql: "SELECT id, name, created_at, last_used_at, prf_wrapped_key FROM passkeys WHERE user_id = ? ORDER BY created_at", args: [req.user.id] })).rows;
      res.json({ ok: true, passkeys: rows.map(k => ({ id: k.id, name: k.name, createdAt: k.created_at, lastUsedAt: k.last_used_at, canUnlock: !!k.prf_wrapped_key })) });
    } catch (e) { next(e); }
  });

  r.get("/passkeys/:id/meta", requireAuth, async (req, res, next) => {
    try {
      const k = (await db.execute({ sql: "SELECT credential_id, prf_salt FROM passkeys WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] })).rows[0];
      if (!k) return res.status(404).json({ error: "ไม่พบ Passkey" });
      res.json({ ok: true, credentialId: k.credential_id, prfSalt: k.prf_salt });
    } catch (e) { next(e); }
  });

  r.post("/passkeys/register/options", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(passwordOnly, req.body, res); if (!b) return;
      if (!await pwOk(req.user.id, b.loginPassword)) return res.status(403).json(BAD_PW);
      const existing = (await db.execute({ sql: "SELECT credential_id FROM passkeys WHERE user_id = ?", args: [req.user.id] })).rows;
      const options = await generateRegistrationOptions({
        rpName: "MyVault", rpID: cfg.rpId, userName: req.user.email, userID: new TextEncoder().encode(req.user.id), attestationType: "none",
        excludeCredentials: existing.map(k => ({ id: k.credential_id })),
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" }
      });
      res.json({ ok: true, options, token: signPayload(cfg.pepper, "webauthn-reg", { c: options.challenge, u: req.user.id }) });
    } catch (e) { next(e); }
  });

  r.post("/passkeys/register/verify", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(webauthnVerifyBody, req.body, res); if (!b) return;
      const t = verifyPayload(cfg.pepper, "webauthn-reg", b.token);
      if (!t || t.u !== req.user.id) return res.status(400).json({ error: "หมดเวลา กรุณาลองใหม่" });
      let v;
      try { v = await verifyRegistrationResponse({ response: b.response, expectedChallenge: t.c, expectedOrigin: cfg.appOrigin, expectedRPID: cfg.rpId, requireUserVerification: false }); }
      catch { return res.status(400).json({ error: "ลงทะเบียน Passkey ไม่สำเร็จ" }); }
      if (!v.verified || !v.registrationInfo) return res.status(400).json({ error: "ลงทะเบียน Passkey ไม่สำเร็จ" });
      const c = v.registrationInfo.credential, id = makeId(), prfSalt = b64u(crypto.randomBytes(32));
      await db.execute({
        sql: "INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, transports, name, prf_salt, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        args: [id, req.user.id, c.id, b64u(c.publicKey), c.counter, JSON.stringify(c.transports || b.response.response?.transports || []), b.name || "Passkey", prfSalt, nowIso()]
      });
      await logActivity(db, cfg, req, req.user.id, "passkey_added", id);
      res.status(201).json({ ok: true, id, credentialId: c.id, prfSalt });
    } catch (e) { next(e); }
  });

  r.post("/passkeys/:id/prf", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(prfBody, req.body, res); if (!b) return;
      if (!await pwOk(req.user.id, b.loginPassword)) return res.status(403).json(BAD_PW);
      const x = await db.execute({ sql: "UPDATE passkeys SET prf_wrapped_key = ?, prf_iv = ? WHERE id = ? AND user_id = ?", args: [b.wrappedKey, b.iv, req.params.id, req.user.id] });
      if (!Number(x.rowsAffected)) return res.status(404).json({ error: "ไม่พบ Passkey" });
      await logActivity(db, cfg, req, req.user.id, "passkey_unlock_enabled", req.params.id);
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.post("/passkeys/:id/delete", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(passwordOnly, req.body, res); if (!b) return;
      if (!await pwOk(req.user.id, b.loginPassword)) return res.status(403).json(BAD_PW);
      await db.execute({ sql: "DELETE FROM passkeys WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "passkey_removed", req.params.id);
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.get("/passkeys/unlock-info", requireAuth, async (req, res, next) => {
    try {
      const rows = (await db.execute({ sql: "SELECT credential_id, prf_salt, prf_wrapped_key, prf_iv, transports FROM passkeys WHERE user_id = ? AND prf_wrapped_key IS NOT NULL", args: [req.user.id] })).rows;
      res.json({ ok: true, credentials: rows.map(k => ({ credentialId: k.credential_id, prfSalt: k.prf_salt, wrappedKey: k.prf_wrapped_key, iv: k.prf_iv, transports: k.transports ? JSON.parse(k.transports) : [] })) });
    } catch (e) { next(e); }
  });

  // ---- tokens for the browser extension (read-only access to ciphertext) ----
  r.get("/api-tokens", requireAuth, async (req, res, next) => {
    try {
      const rows = (await db.execute({ sql: "SELECT id, name, created_at, last_used_at FROM api_tokens WHERE user_id = ? ORDER BY created_at", args: [req.user.id] })).rows;
      res.json({ ok: true, tokens: rows.map(t => ({ id: t.id, name: t.name, createdAt: t.created_at, lastUsedAt: t.last_used_at })) });
    } catch (e) { next(e); }
  });
  r.post("/api-tokens", requireAuth, limiter, async (req, res, next) => {
    try {
      if (req.viaToken) return res.status(403).json({ error: "ไม่อนุญาต" });
      const b = parse(apiTokenBody, req.body, res); if (!b) return;
      if (!await pwOk(req.user.id, b.loginPassword)) return res.status(403).json(BAD_PW);
      const token = `mvx_${crypto.randomBytes(32).toString("base64url")}`, id = makeId();
      await db.execute({ sql: "INSERT INTO api_tokens (id, user_id, token_hash, name, created_at) VALUES (?, ?, ?, ?, ?)", args: [id, req.user.id, apiTokenHash(cfg.pepper, token), b.name, nowIso()] });
      await logActivity(db, cfg, req, req.user.id, "extension_token_created", id);
      res.status(201).json({ ok: true, id, token });
    } catch (e) { next(e); }
  });
  r.post("/api-tokens/:id/delete", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM api_tokens WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "extension_token_revoked", req.params.id);
      res.json({ ok: true });
    } catch (e) { next(e); }
  });
  return r;
}
