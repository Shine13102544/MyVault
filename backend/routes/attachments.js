import { Router } from "express";
import express from "express";
import { parse, attachmentBody } from "../validation.js";
import { nowIso } from "../security.js";
import { logActivity } from "../middleware.js";

const MAX_PER_ITEM = 8;
const MAX_TOTAL_BYTES = 100 * 1024 * 1024;

export function attachmentRoutes({ db, cfg, requireAuth }) {
  const r = Router();
  const json = express.json({ limit: "3mb" });

  r.post("/attachments", json, requireAuth, async (req, res, next) => {
    try {
      const b = parse(attachmentBody, req.body, res); if (!b) return;
      const item = (await db.execute({ sql: "SELECT id FROM vault_items WHERE id = ? AND user_id = ?", args: [b.itemId, req.user.id] })).rows[0];
      if (!item) return res.status(404).json({ error: "ไม่พบรายการที่จะแนบไฟล์" });
      const usage = (await db.execute({
        sql: "SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes, SUM(CASE WHEN item_id = ? THEN 1 ELSE 0 END) AS per FROM attachments WHERE user_id = ?",
        args: [b.itemId, req.user.id]
      })).rows[0];
      const exists = (await db.execute({ sql: "SELECT id FROM attachments WHERE id = ? AND user_id = ?", args: [b.id, req.user.id] })).rows[0];
      if (!exists && Number(usage.per || 0) >= MAX_PER_ITEM) return res.status(400).json({ error: `แนบไฟล์ได้สูงสุด ${MAX_PER_ITEM} ไฟล์ต่อรายการ` });
      if (!exists && Number(usage.bytes) + b.size > MAX_TOTAL_BYTES) return res.status(400).json({ error: "พื้นที่ไฟล์แนบเต็ม (100 MB)" });
      await db.execute({
        sql: `INSERT INTO attachments (id, user_id, item_id, encrypted_blob, iv, size, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(id) DO UPDATE SET encrypted_blob = excluded.encrypted_blob, iv = excluded.iv, size = excluded.size
              WHERE attachments.user_id = excluded.user_id`,
        args: [b.id, req.user.id, b.itemId, b.encryptedBlob, b.iv, b.size, nowIso()]
      });
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.get("/attachments/:id", requireAuth, async (req, res, next) => {
    try {
      const a = (await db.execute({ sql: "SELECT id, item_id, encrypted_blob, iv FROM attachments WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] })).rows[0];
      if (!a) return res.status(404).json({ error: "ไม่พบไฟล์แนบ" });
      res.json({ ok: true, attachment: { id: a.id, itemId: a.item_id, encryptedBlob: a.encrypted_blob, iv: a.iv } });
    } catch (e) { next(e); }
  });

  r.delete("/attachments/:id", requireAuth, async (req, res, next) => {
    try {
      await db.execute({ sql: "DELETE FROM attachments WHERE id = ? AND user_id = ?", args: [req.params.id, req.user.id] });
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  return r;
}
