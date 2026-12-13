import crypto from "node:crypto";

export const sha256 = (value) => crypto.createHash("sha256").update(value).digest("hex");
export const makeId = () => crypto.randomUUID();
export const nowIso = () => new Date().toISOString();
export const b64u = (buf) => Buffer.from(buf).toString("base64url");

export function safeEqual(a, b) {
  const aa = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

export function hmac(secret, value) {
  return crypto.createHmac("sha256", secret).update(value).digest("hex");
}

/** Server-side secrets are all derived from SESSION_PEPPER with separate labels. */
export function subkey(pepper, label) {
  return Buffer.from(crypto.hkdfSync("sha256", pepper, "myvault", label, 32));
}

export const sessionHash = (pepper, token) => hmac(subkey(pepper, "session"), token);

/** AES-256-GCM encryption of small server-held secrets (the login 2FA secret). */
export function sealSecret(pepper, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", subkey(pepper, "totp"), iv);
  const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return b64u(Buffer.concat([iv, ct, cipher.getAuthTag()]));
}
export function openSecret(pepper, sealed) {
  const raw = Buffer.from(sealed, "base64url");
  const decipher = crypto.createDecipheriv("aes-256-gcm", subkey(pepper, "totp"), raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  return Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]).toString("utf8");
}

/** Short-lived signed token that proves the login password was accepted (step 1 of 2FA). */
export function signChallenge(pepper, userId, ttlMs = 5 * 60 * 1000) {
  const body = b64u(JSON.stringify({ u: userId, e: Date.now() + ttlMs, n: crypto.randomBytes(8).toString("hex") }));
  return `${body}.${hmac(subkey(pepper, "challenge"), body)}`;
}
export function verifyChallenge(pepper, token) {
  const [body, sig] = String(token || "").split(".");
  if (!body || !sig || !safeEqual(sig, hmac(subkey(pepper, "challenge"), body))) return null;
  try {
    const data = JSON.parse(Buffer.from(body, "base64url").toString());
    return data.e > Date.now() ? data.u : null;
  } catch { return null; }
}

export function newBackupCodes(n = 10) {
  return Array.from({ length: n }, () => {
    const h = crypto.randomBytes(5).toString("hex");
    return `${h.slice(0, 5)}-${h.slice(5)}`;
  });
}
export const hashBackupCode = (pepper, code) => hmac(subkey(pepper, "backup"), String(code).toLowerCase().replace(/[^a-f0-9]/g, ""));

/** Private/loopback hosts may use plain http (home routers, NAS, local dev); everything else must be https. */
export function isAllowedUrl(value) {
  try {
    const u = new URL(value);
    if (u.protocol === "https:") return true;
    if (u.protocol !== "http:") return false;
    const h = u.hostname;
    return h === "localhost" || h.endsWith(".local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(h);
  } catch { return false; }
}

/** Generic short-lived signed payload (used for WebAuthn challenges). */
export function signPayload(pepper, label, obj, ttlMs = 5 * 60 * 1000) {
  const body = b64u(JSON.stringify({ ...obj, e: Date.now() + ttlMs }));
  return `${body}.${hmac(subkey(pepper, label), body)}`;
}
export function verifyPayload(pepper, label, token) {
  const [body, sig] = String(token || "").split(".");
  if (!body || !sig || !safeEqual(sig, hmac(subkey(pepper, label), body))) return null;
  try { const d = JSON.parse(Buffer.from(body, "base64url").toString()); return d.e > Date.now() ? d : null; } catch { return null; }
}
export const apiTokenHash = (pepper, token) => hmac(subkey(pepper, "apitoken"), token);

/** True for loopback, private, link-local and other non-public addresses (SSRF guard). */
export function isPrivateAddress(ip) {
  if (!ip) return true;
  if (ip.includes(":")) {
    const v = ip.toLowerCase();
    if (v === "::1" || v === "::" || v.startsWith("fe8") || v.startsWith("fe9") || v.startsWith("fea") || v.startsWith("feb") || v.startsWith("fc") || v.startsWith("fd")) return true;
    const m = v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    return m ? isPrivateAddress(m[1]) : false;
  }
  const [a, b] = ip.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}
