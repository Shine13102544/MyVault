// Browser-side TOTP (RFC 6238) for the codes stored inside vault items. Secrets never leave the vault.
const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(str) {
  const clean = String(str).toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, val = 0; const out = [];
  for (const ch of clean) {
    const i = A.indexOf(ch);
    if (i < 0) throw new Error("invalid base32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Uint8Array.from(out);
}

/** Accepts a bare secret ("JBSW Y3DP...") or an otpauth:// URI; returns a normalised secret or "" when empty. */
export function normalizeTotpInput(input) {
  const text = String(input || "").trim();
  if (!text) return "";
  let secret = text;
  if (/^otpauth:\/\//i.test(text)) {
    const s = new URL(text).searchParams.get("secret");
    if (!s) throw new Error("ไม่พบ secret ใน otpauth URI");
    secret = s;
  }
  secret = secret.toUpperCase().replace(/[\s-]/g, "");
  base32Decode(secret); // throws when invalid
  if (secret.length < 16) throw new Error("secret สั้นเกินไป");
  return secret;
}

export async function totpNow(secret, time = Date.now(), period = 30, digits = 6) {
  const counter = Math.floor(time / 1000 / period);
  const msg = new ArrayBuffer(8);
  new DataView(msg).setBigUint64(0, BigInt(counter));
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[h.length - 1] & 15;
  const bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return { code: String(bin % 10 ** digits).padStart(digits, "0"), remaining: period - (Math.floor(time / 1000) % period), period };
}
