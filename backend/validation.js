import { z } from "zod";
import { isAllowedUrl } from "./security.js";

const b64 = (min, max) => z.string().min(min).max(max).regex(/^[A-Za-z0-9_-]+$/);

export const email = z.string().trim().toLowerCase().email().max(254);
export const loginBody = z.object({ email, password: z.string().min(1).max(1024) });
export const twoFaLoginBody = z.object({ challenge: z.string().min(10).max(600), code: z.string().trim().min(4).max(24) });

export const urlField = z.string().trim().max(2048).refine(v => v === "" || isAllowedUrl(v), "ลิงก์ต้องเป็น HTTPS ที่ถูกต้อง (HTTP ใช้ได้เฉพาะ localhost/เครือข่ายภายใน)");
export const platformBody = z.object({
  name: z.string().trim().min(1, "ชื่อแพลตฟอร์มต้องมี 1–80 ตัวอักษร").max(80, "ชื่อแพลตฟอร์มต้องมี 1–80 ตัวอักษร"),
  websiteUrl: urlField.optional().default(""),
  iconKey: z.string().max(40).optional().default("globe")
});
export const platformBulkBody = z.object({ platforms: z.array(platformBody).min(1).max(200) });

const itemFields = {
  platformId: z.string().max(80).nullish(),
  encryptedPayload: z.string().min(1).max(20000),
  iv: b64(16, 32),
  encVersion: z.number().int().min(1).max(2).optional().default(2)
};
export const itemBody = z.object({ id: z.string().min(1).max(80).optional(), ...itemFields });
export const itemBulkBody = z.object({ items: z.array(z.object({ id: z.string().min(1).max(80), ...itemFields })).min(1).max(500) });

export const kdfSchema = z.object({
  algorithm: z.literal("Argon2id"),
  iterations: z.number().int().min(2).max(10),
  memorySize: z.number().int().min(19456).max(262144),
  parallelism: z.number().int().min(1).max(4),
  hashLength: z.literal(32)
});
export const rewrapBody = z.object({
  loginPassword: z.string().min(1).max(1024),
  salt: b64(16, 64), kdf: kdfSchema, wrappedKey: b64(32, 200), iv: b64(16, 32)
});
export const recoveryBody = z.object({ loginPassword: z.string().min(1).max(1024), wrappedKey: b64(32, 200), iv: b64(16, 32) });
export const changePasswordBody = z.object({
  currentPassword: z.string().min(1).max(1024),
  newPassword: z.string().min(14, "รหัสผ่านใหม่ต้องมีอย่างน้อย 14 ตัวอักษร").max(1024)
});
export const passwordOnly = z.object({ loginPassword: z.string().min(1).max(1024) });
export const codeBody = z.object({ code: z.string().trim().min(6).max(24) });
export const disable2faBody = z.object({ loginPassword: z.string().min(1).max(1024), code: z.string().trim().min(4).max(24) });

/** Express helper: parse or answer 400 with the first human-readable message. */
export function parse(schema, data, res) {
  const r = schema.safeParse(data ?? {});
  if (r.success) return r.data;
  res.status(400).json({ error: r.error.issues[0]?.message?.startsWith("Invalid") ? "ข้อมูลที่ส่งมาไม่ถูกต้อง" : (r.error.issues[0]?.message || "ข้อมูลที่ส่งมาไม่ถูกต้อง") });
  return null;
}

export const attachmentBody = z.object({
  id: z.string().min(1).max(80), itemId: z.string().min(1).max(80),
  encryptedBlob: z.string().min(1).max(1_500_000), iv: b64(16, 32), size: z.number().int().min(0).max(1_048_576)
});
export const webauthnVerifyBody = z.object({ token: z.string().min(10).max(4000), response: z.record(z.string(), z.any()), name: z.string().trim().max(60).optional() });
export const passkeyLoginOptionsBody = z.object({ challenge: z.string().min(10).max(600) });
export const passkeyLoginVerifyBody = z.object({ challenge: z.string().min(10).max(600), token: z.string().min(10).max(4000), response: z.record(z.string(), z.any()) });
export const prfBody = z.object({ loginPassword: z.string().min(1).max(1024), wrappedKey: b64(32, 200), iv: b64(16, 32) });
export const apiTokenBody = z.object({ loginPassword: z.string().min(1).max(1024), name: z.string().trim().min(1).max(60) });
