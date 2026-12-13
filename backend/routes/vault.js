import { Router } from "express";
import { hashPassword, verifyPassword } from "../passhash.js";
import express from "express";
import { parse, itemBody, itemBulkBody, platformBody, platformBulkBody, rewrapBody, recoveryBody, passwordOnly } from "../validation.js";
import { makeId, nowIso } from "../security.js";
import { logActivity, makeLimiter } from "../middleware.js";

export function vaultRoutes({ db, cfg, requireAuth }) {
  const r = Router();
  const bulkJson = express.json({ limit: "4mb" });
  const sensitive = makeLimiter(cfg, db, { prefix: "vault", limit: 20, message: { error: "ทำรายการบ่อยเกินไป กรุณารอสักครู่" } });

  async function checkLoginPassword(userId, password) {
    const u = (await db.execute({ sql: "SELECT login_password_hash FROM users WHERE id = ?", args: [userId] })).rows[0];
    return !!u && await verifyPassword(u.login_password_hash, password).catch(() => false);
  }

  // ---------- key envelopes ----------
  r.get("/vault/key-envelope", requireAuth, async (req, res, next) => {
    try {
      const row = (await db.execute({
        sql: "SELECT vault_salt, vault_kdf_json, wrapped_vault_key, wrapped_vault_key_iv, recovery_wrapped_key FROM users WHERE id = ?",
        args: [req.user.id]
      })).rows[0];
      if (!row) return res.status(404).json({ error: "ไม่พบข้อมูล Vault" });
      res.json({ ok: true, envelope: {
        salt: row.vault_salt, kdf: JSON.parse(row.vault_kdf_json),
        wrappedKey: row.wrapped_vault_key, iv: row.wrapped_vault_key_iv, hasRecovery: !!row.recovery_wrapped_key
      }});
    } catch (e) { next(e); }
  });

  r.post("/vault/rewrap", requireAuth, sensitive, async (req, res, next) => {
    try {
      const b = parse(rewrapBody, req.body, res); if (!b) return;
      if (!await checkLoginPassword(req.user.id, b.loginPassword)) return res.status(403).json({ error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" });
      await db.execute({
        sql: "UPDATE users SET vault_salt = ?, vault_kdf_json = ?, wrapped_vault_key = ?, wrapped_vault_key_iv = ? WHERE id = ?",
        args: [b.salt, JSON.stringify(b.kdf), b.wrappedKey, b.iv, req.user.id]
      });
      await db.execute({ sql: "DELETE FROM sessions WHERE user_id = ? AND id <> ?", args: [req.user.id, req.sessionId] });
      await logActivity(db, cfg, req, req.user.id, "master_password_changed");
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.post("/vault/recovery", requireAuth, sensitive, async (req, res, next) => {
    try {
      const b = parse(recoveryBody, req.body, res); if (!b) return;
      if (!await checkLoginPassword(req.user.id, b.loginPassword)) return res.status(403).json({ error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" });
      await db.execute({ sql: "UPDATE users SET recovery_wrapped_key = ?, recovery_iv = ? WHERE id = ?", args: [b.wrappedKey, b.iv, req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "recovery_key_created");
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.get("/vault/recovery-envelope", requireAuth, sensitive, async (req, res, next) => {
    try {
      const u = (await db.execute({ sql: "SELECT recovery_wrapped_key, recovery_iv FROM users WHERE id = ?", args: [req.user.id] })).rows[0];
      if (!u?.recovery_wrapped_key) return res.status(404).json({ error: "ยังไม่ได้สร้าง Recovery Key" });
      res.json({ ok: true, envelope: { wrappedKey: u.recovery_wrapped_key, iv: u.recovery_iv } });
    } catch (e) { next(e); }
  });

  r.post("/vault/backup-mark", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "UPDATE users SET last_backup_at = ? WHERE id = ?", args: [nowIso(), req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "backup_exported");
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  // ---------- platforms ----------
  r.get("/platforms", requireAuth, async (req, res, next) => {
    try {
      const result = await db.execute({
        sql: "SELECT id, name, website_url, icon_key, sort_order FROM platforms WHERE user_id = ? ORDER BY sort_order, name",
        args: [req.user.id]
      });
      res.json({ ok: true, platforms: result.rows });
    } catch (e) { next(e); }
  });

  r.post("/platforms", requireAuth, async (req, res, next) => {
    try {
      const b = parse(platformBody, req.body, res); if (!b) return;
      const id = makeId(), now = nowIso();
      await db.execute({
        sql: "INSERT INTO platforms (id, user_id, name, website_url, icon_key, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
        args: [id, req.user.id, b.name, b.websiteUrl, b.iconKey, now, now]
      });
      await logActivity(db, cfg, req, req.user.id, "platform_created", id);
      res.status(201).json({ ok: true, platform: { id, name: b.name, website_url: b.websiteUrl, icon_key: b.iconKey } });
    } catch (e) { next(e); }
  });

  r.post("/platforms/bulk", bulkJson, requireAuth, async (req, res, next) => {
    try {
      const b = parse(platformBulkBody, req.body, res); if (!b) return;
      const now = nowIso();
      const created = b.platforms.map(p => ({ id: makeId(), name: p.name, website_url: p.websiteUrl, icon_key: p.iconKey }));
      await db.batch(created.map(p => ({
        sql: "INSERT INTO platforms (id, user_id, name, website_url, icon_key, sort_order, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
        args: [p.id, req.user.id, p.name, p.website_url, p.icon_key, now, now]
      })), "write");
      await logActivity(db, cfg, req, req.user.id, "platforms_imported", String(created.length));
      res.status(201).json({ ok: true, platforms: created });
    } catch (e) { next(e); }
  });

  r.put("/platforms/:id", requireAuth, async (req, res, next) => {
    try {
      const b = parse(platformBody, req.body, res); if (!b) return;
      const result = await db.execute({
        sql: "UPDATE platforms SET name = ?, website_url = ?, icon_key = ?, updated_at = ? WHERE id = ? AND user_id = ?",
        args: [b.name, b.websiteUrl, b.iconKey, nowIso(), req.params.id, req.user.id]
      });
      if (Number(result.rowsAffected) === 0) return res.status(404).json({ error: "ไม่พบแพลตฟอร์ม" });
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.delete("/platforms/:id", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM platforms WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "platform_deleted", req.params.id);
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  // ---------- vault items (ciphertext only) ----------
  const UPSERT = `INSERT INTO vault_items (id, user_id, platform_id, encrypted_payload, payload_iv, enc_version, created_at, updated_at)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                  ON CONFLICT(id) DO UPDATE SET platform_id=excluded.platform_id, encrypted_payload=excluded.encrypted_payload,
                  payload_iv=excluded.payload_iv, enc_version=excluded.enc_version, updated_at=excluded.updated_at
                  WHERE vault_items.user_id = excluded.user_id`;

  r.get("/vault/items", requireAuth, async (req, res, next) => {
    try {
      const result = await db.execute({
        sql: "SELECT id, platform_id, encrypted_payload, payload_iv, enc_version, created_at, updated_at FROM vault_items WHERE user_id = ? ORDER BY updated_at DESC",
        args: [req.user.id]
      });
      res.json({ ok: true, items: result.rows });
    } catch (e) { next(e); }
  });

  r.post("/vault/items", requireAuth, async (req, res, next) => {
    try {
      const b = parse(itemBody, req.body, res); if (!b) return;
      if (b.platformId) {
        const p = await db.execute({ sql: "SELECT id FROM platforms WHERE id = ? AND user_id = ?", args: [b.platformId, req.user.id] });
        if (!p.rows[0]) return res.status(400).json({ error: "ไม่พบแพลตฟอร์มที่เลือก" });
      }
      const id = b.id || makeId(), now = nowIso();
      await db.execute({ sql: UPSERT, args: [id, req.user.id, b.platformId || null, b.encryptedPayload, b.iv, b.encVersion, now, now] });
      res.json({ ok: true, id });
    } catch (e) { next(e); }
  });

  r.post("/vault/items/bulk", bulkJson, requireAuth, sensitive, async (req, res, next) => {
    try {
      const b = parse(itemBulkBody, req.body, res); if (!b) return;
      const owned = new Set((await db.execute({ sql: "SELECT id FROM platforms WHERE user_id = ?", args: [req.user.id] })).rows.map(x => x.id));
      const now = nowIso();
      await db.batch(b.items.map(i => ({
        sql: UPSERT,
        args: [i.id, req.user.id, i.platformId && owned.has(i.platformId) ? i.platformId : null, i.encryptedPayload, i.iv, i.encVersion, now, now]
      })), "write");
      await logActivity(db, cfg, req, req.user.id, "items_bulk_saved", String(b.items.length));
      res.json({ ok: true, count: b.items.length });
    } catch (e) { next(e); }
  });

  r.delete("/vault/items/:id", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM attachments WHERE item_id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      await db.execute({ sql: "DELETE FROM vault_items WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      await logActivity(db, cfg, req, req.user.id, "item_deleted", req.params.id);
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  // ---------- sessions & activity ----------
  r.get("/sessions", requireAuth, async (req, res, next) => {
    try {
      const result = await db.execute({
        sql: "SELECT id, created_at, expires_at, last_seen_at FROM sessions WHERE user_id = ? ORDER BY last_seen_at DESC",
        args: [req.user.id]
      });
      res.json({ ok: true, sessions: result.rows.map(s => ({ ...s, current: s.id === req.sessionId })) });
    } catch (e) { next(e); }
  });

  r.delete("/sessions/:id", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM sessions WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.get("/activity", requireAuth, async (req, res, next) => {
    try {
      const rows = (await db.execute({
        sql: "SELECT action, target_id, created_at, meta FROM activity_logs WHERE user_id = ? ORDER BY created_at DESC LIMIT 100",
        args: [req.user.id]
      })).rows;
      res.json({ ok: true, activity: rows.map(a => ({ action: a.action, targetId: a.target_id, createdAt: a.created_at, meta: a.meta ? JSON.parse(a.meta) : {} })) });
    } catch (e) { next(e); }
  });

  return r;
}
