import { Router } from "express";
import { hashPassword, verifyPassword } from "../passhash.js";
import { parse, changePasswordBody, passwordOnly, codeBody, disable2faBody } from "../validation.js";
import { sealSecret, openSecret, newBackupCodes, hashBackupCode } from "../security.js";
import { newTotpSecret, verifyTotp, otpauthUri } from "../totp.js";
import { logActivity, makeLimiter } from "../middleware.js";

export function accountRoutes({ db, cfg, requireAuth }) {
  const r = Router();
  const limiter = makeLimiter(cfg, db, { prefix: "account", limit: 20, message: { error: "ทำรายการบ่อยเกินไป กรุณารอสักครู่" } });

  const getUser = async (id) => (await db.execute({ sql: "SELECT * FROM users WHERE id = ?", args: [id] })).rows[0];
  const passwordOk = (u, pw) => verifyPassword(u.login_password_hash, pw).catch(() => false);

  r.post("/change-login-password", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(changePasswordBody, req.body, res); if (!b) return;
      const u = await getUser(req.user.id);
      if (!await passwordOk(u, b.currentPassword)) return res.status(403).json({ error: "รหัสผ่านปัจจุบันไม่ถูกต้อง" });
      const hash = await hashPassword(b.newPassword);
      await db.execute({ sql: "UPDATE users SET login_password_hash = ? WHERE id = ?", args: [hash, u.id] });
      await db.execute({ sql: "DELETE FROM sessions WHERE user_id = ? AND id <> ?", args: [u.id, req.sessionId] });
      await logActivity(db, cfg, req, u.id, "login_password_changed");
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  // Step 1: create a pending secret and return it so the authenticator app can be set up.
  r.post("/2fa/setup", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(passwordOnly, req.body, res); if (!b) return;
      const u = await getUser(req.user.id);
      if (Number(u.totp_enabled) === 1) return res.status(409).json({ error: "เปิดใช้การยืนยันตัวตนสองชั้นอยู่แล้ว" });
      if (!await passwordOk(u, b.loginPassword)) return res.status(403).json({ error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" });
      const secret = newTotpSecret();
      await db.execute({ sql: "UPDATE users SET totp_pending_enc = ? WHERE id = ?", args: [sealSecret(cfg.pepper, secret), u.id] });
      res.json({ ok: true, secret, uri: otpauthUri(secret, u.email) });
    } catch (e) { next(e); }
  });

  // Step 2: the user proves the authenticator works; only then is 2FA switched on. Backup codes are shown once.
  r.post("/2fa/enable", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(codeBody, req.body, res); if (!b) return;
      const u = await getUser(req.user.id);
      if (!u.totp_pending_enc) return res.status(400).json({ error: "กรุณาเริ่มตั้งค่าใหม่" });
      const step = verifyTotp(openSecret(cfg.pepper, u.totp_pending_enc), b.code);
      if (step === null) return res.status(400).json({ error: "รหัสไม่ถูกต้อง ลองใหม่อีกครั้ง" });
      const codes = newBackupCodes();
      await db.execute({
        sql: "UPDATE users SET totp_secret_enc = ?, totp_pending_enc = NULL, totp_enabled = 1, totp_last_step = ?, totp_backup_hashes = ? WHERE id = ?",
        args: [u.totp_pending_enc, step, JSON.stringify(codes.map(c => hashBackupCode(cfg.pepper, c))), u.id]
      });
      await logActivity(db, cfg, req, u.id, "2fa_enabled");
      res.json({ ok: true, backupCodes: codes });
    } catch (e) { next(e); }
  });

  r.post("/2fa/disable", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(disable2faBody, req.body, res); if (!b) return;
      const u = await getUser(req.user.id);
      if (Number(u.totp_enabled) !== 1) return res.json({ ok: true });
      if (!await passwordOk(u, b.loginPassword)) return res.status(403).json({ error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" });
      const step = verifyTotp(openSecret(cfg.pepper, u.totp_secret_enc), b.code);
      if (step === null) return res.status(403).json({ error: "รหัสยืนยันไม่ถูกต้อง" });
      await db.execute({ sql: "UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_pending_enc = NULL, totp_backup_hashes = NULL WHERE id = ?", args: [u.id] });
      await logActivity(db, cfg, req, u.id, "2fa_disabled");
      res.json({ ok: true });
    } catch (e) { next(e); }
  });

  r.post("/2fa/backup-codes", requireAuth, limiter, async (req, res, next) => {
    try {
      const b = parse(disable2faBody, req.body, res); if (!b) return;
      const u = await getUser(req.user.id);
      if (Number(u.totp_enabled) !== 1) return res.status(400).json({ error: "ยังไม่ได้เปิดใช้ 2FA" });
      if (!await passwordOk(u, b.loginPassword)) return res.status(403).json({ error: "รหัสผ่านเข้าสู่ระบบไม่ถูกต้อง" });
      if (verifyTotp(openSecret(cfg.pepper, u.totp_secret_enc), b.code) === null) return res.status(403).json({ error: "รหัสยืนยันไม่ถูกต้อง" });
      const codes = newBackupCodes();
      await db.execute({ sql: "UPDATE users SET totp_backup_hashes = ? WHERE id = ?", args: [JSON.stringify(codes.map(c => hashBackupCode(cfg.pepper, c))), u.id] });
      await logActivity(db, cfg, req, u.id, "backup_codes_regenerated");
      res.json({ ok: true, backupCodes: codes });
    } catch (e) { next(e); }
  });

  return r;
}
