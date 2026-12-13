// All vault cryptography lives here. It runs in the browser and, unchanged, in Node (setup script + tests).
// The Master Password and the vault key never leave this module's callers.
import { argon2id } from "../vendor/hash-wasm.esm.js";

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;
let vaultKey = null; // non-extractable CryptoKey, kept in memory only

export const DEFAULT_KDF = Object.freeze({ algorithm: "Argon2id", iterations: 3, memorySize: 65536, parallelism: 1, hashLength: 32 });

// ---------- encoding helpers ----------
export function fromB64url(value) {
  const b64 = String(value).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}
export function toB64url(bytes) {
  let bin = "";
  for (const b of new Uint8Array(bytes)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(bytes) {
  let bits = 0, val = 0, out = "";
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32decode(str) {
  let bits = 0, val = 0; const out = [];
  for (const ch of str) { const i = B32.indexOf(ch); if (i < 0) throw new Error("bad"); val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return Uint8Array.from(out);
}

// ---------- KDF safety ----------
export function assertSafeKdf(kdf) {
  const ok = kdf?.algorithm === "Argon2id" &&
    Number.isInteger(kdf.iterations) && kdf.iterations >= 2 && kdf.iterations <= 10 &&
    Number.isInteger(kdf.memorySize) && kdf.memorySize >= 19456 && kdf.memorySize <= 262144 &&
    Number.isInteger(kdf.parallelism) && kdf.parallelism >= 1 && kdf.parallelism <= 4 &&
    kdf.hashLength === 32;
  if (!ok) throw new Error("พารามิเตอร์การเข้ารหัสไม่ถูกต้อง");
}

async function deriveMasterKey(masterPassword, salt, kdf, usages = ["encrypt", "decrypt"]) {
  assertSafeKdf(kdf);
  const bytes = await argon2id({
    password: masterPassword, salt, parallelism: kdf.parallelism, iterations: kdf.iterations,
    memorySize: kdf.memorySize, hashLength: kdf.hashLength, outputType: "binary"
  });
  return subtle.importKey("raw", bytes, "AES-GCM", false, usages);
}

async function recoveryWrappingKey(recoveryBytes, usages) {
  const base = await subtle.importKey("raw", recoveryBytes, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("myvault-recovery-v1") },
    base, { name: "AES-GCM", length: 256 }, false, usages
  );
}

const aesWrap = async (key, rawBytes) => {
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, rawBytes);
  return { wrappedKey: toB64url(ct), iv: toB64url(iv) };
};
const aesUnwrap = (key, wrappedKey, iv) =>
  subtle.decrypt({ name: "AES-GCM", iv: fromB64url(iv), tagLength: 128 }, key, fromB64url(wrappedKey));

// ---------- key material lifecycle ----------
/** Wraps an existing raw vault key under a (new) Master Password. */
export async function wrapForMaster(rawVaultKey, masterPassword, kdf = DEFAULT_KDF) {
  const salt = rand(16);
  const key = await deriveMasterKey(masterPassword, salt, kdf);
  return { salt: toB64url(salt), kdf: { ...kdf }, ...(await aesWrap(key, rawVaultKey)) };
}

/** Human-friendly recovery key: 52 base32 characters in groups of 4. */
export const formatRecoveryKey = (bytes) => b32encode(bytes).match(/.{1,4}/g).join("-");
export function parseRecoveryKey(text) {
  const clean = String(text).toUpperCase().replace(/[^A-Z2-7]/g, "");
  if (clean.length !== 52) throw new Error("Recovery Key ต้องมี 52 ตัวอักษร (A–Z, 2–7)");
  return b32decode(clean);
}

export async function wrapForRecovery(rawVaultKey) {
  const recoveryBytes = rand(32);
  const key = await recoveryWrappingKey(recoveryBytes, ["encrypt"]);
  return { recoveryKey: formatRecoveryKey(recoveryBytes), ...(await aesWrap(key, rawVaultKey)) };
}
export async function unwrapWithRecovery(recoveryKeyText, envelope) {
  const key = await recoveryWrappingKey(parseRecoveryKey(recoveryKeyText), ["decrypt"]);
  try { return new Uint8Array(await aesUnwrap(key, envelope.wrappedKey, envelope.iv)); }
  catch { throw new Error("Recovery Key ไม่ถูกต้อง"); }
}

/** Used by the setup script: brand-new random vault key, wrapped by the Master Password and by a Recovery Key. */
export async function createVaultMaterial(masterPassword) {
  const raw = rand(32);
  const master = await wrapForMaster(raw, masterPassword);
  const recovery = await wrapForRecovery(raw);
  return { master, recovery };
}

export async function unwrapRawKey(masterPassword, envelope) {
  assertSafeKdf(envelope.kdf);
  const key = await deriveMasterKey(masterPassword, fromB64url(envelope.salt), envelope.kdf, ["decrypt"]);
  try { return new Uint8Array(await aesUnwrap(key, envelope.wrappedKey, envelope.iv)); }
  catch { throw new Error("Master Password ไม่ถูกต้อง"); }
}

export async function useRawKey(raw) {
  vaultKey = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}
export async function unlockVault(masterPassword, envelope) {
  const raw = await unwrapRawKey(masterPassword, envelope);
  await useRawKey(raw);
  raw.fill(0);
  return true;
}
export const lockVault = () => { vaultKey = null; };
export const isUnlocked = () => vaultKey !== null;

// ---------- item encryption ----------
// v1 (legacy): no associated data. v2: the item id is bound into the GCM tag, so the server cannot
// swap one record's ciphertext into another record without detection.
const aad = (id) => enc.encode(`myvault:item:v2:${id}`);

export async function encryptPayload(payload, itemId, key = vaultKey) {
  if (!key) throw new Error("Vault is locked");
  const iv = rand(12);
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: 128, additionalData: aad(itemId) }, key, enc.encode(JSON.stringify(payload))
  );
  return { encryptedPayload: toB64url(ct), iv: toB64url(iv), encVersion: 2 };
}

export async function decryptPayload(item, key = vaultKey) {
  if (!key) throw new Error("Vault is locked");
  const version = Number(item.enc_version ?? item.encVersion ?? 1);
  const params = { name: "AES-GCM", iv: fromB64url(item.payload_iv ?? item.iv), tagLength: 128 };
  if (version >= 2) params.additionalData = aad(item.id);
  const plain = await subtle.decrypt(params, key, fromB64url(item.encrypted_payload ?? item.encryptedPayload));
  return JSON.parse(dec.decode(plain));
}

/** Imports a raw key as a standalone CryptoKey (used when reading a backup made with another Master Password). */
export const keyFromRaw = (raw) => subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

// ---------- attachments ----------
const fileAad = (id) => enc.encode(`myvault:file:v1:${id}`);
export async function encryptBytes(bytes, fileId, key = vaultKey) {
  if (!key) throw new Error("Vault is locked");
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128, additionalData: fileAad(fileId) }, key, bytes);
  return { encryptedBlob: toB64url(ct), iv: toB64url(iv) };
}
export async function decryptBytes({ encryptedBlob, iv }, fileId, key = vaultKey) {
  if (!key) throw new Error("Vault is locked");
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: fromB64url(iv), tagLength: 128, additionalData: fileAad(fileId) }, key, fromB64url(encryptedBlob)));
}

// ---------- passkey (WebAuthn PRF) unlock ----------
// The authenticator's PRF output is a secret only the user's device can reproduce; it wraps the vault key.
async function prfWrappingKey(prfBytes, usages) {
  const base = await subtle.importKey("raw", prfBytes, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("myvault-passkey-v1") }, base, { name: "AES-GCM", length: 256 }, false, usages);
}
export async function wrapWithPrf(rawVaultKey, prfBytes) { return aesWrap(await prfWrappingKey(prfBytes, ["encrypt"]), rawVaultKey); }
export async function unwrapWithPrf(prfBytes, { wrappedKey, iv }) {
  try { return new Uint8Array(await aesUnwrap(await prfWrappingKey(prfBytes, ["decrypt"]), wrappedKey, iv)); }
  catch { throw new Error("Passkey นี้ปลดล็อก Vault ไม่ได้ (อาจเปลี่ยนอุปกรณ์หรือถูกรีเซ็ต)"); }
}
