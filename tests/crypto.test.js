import test from "node:test";
import assert from "node:assert/strict";
import {
  createVaultMaterial, unlockVault, unwrapRawKey, unwrapWithRecovery, keyFromRaw, lockVault,
  encryptPayload, decryptPayload, wrapForMaster, fromB64url, toB64url, assertSafeKdf, parseRecoveryKey, DEFAULT_KDF
} from "../frontend/js/crypto.js";

const MASTER = "correct horse battery staple long";
const material = await createVaultMaterial(MASTER);
const asRow = (id, e) => ({ id, encrypted_payload: e.encryptedPayload, payload_iv: e.iv, enc_version: e.encVersion });

test("unlocks with the right Master Password and round-trips an item", async () => {
  await unlockVault(MASTER, material.master);
  const e = await encryptPayload({ title: "x", password: "p" }, "item-1");
  assert.deepEqual(await decryptPayload(asRow("item-1", e)), { title: "x", password: "p" });
});

test("rejects a wrong Master Password", async () => {
  await assert.rejects(unlockVault("not the master password at all", material.master), /Master Password/);
});

test("detects modified ciphertext", async () => {
  await unlockVault(MASTER, material.master);
  const e = await encryptPayload({ a: 1 }, "item-2");
  const bytes = fromB64url(e.encryptedPayload); bytes[0] ^= 1;
  await assert.rejects(decryptPayload(asRow("item-2", { ...e, encryptedPayload: toB64url(bytes) })));
});

test("detects a modified IV", async () => {
  await unlockVault(MASTER, material.master);
  const e = await encryptPayload({ a: 1 }, "item-3");
  const iv = fromB64url(e.iv); iv[0] ^= 1;
  await assert.rejects(decryptPayload(asRow("item-3", { ...e, iv: toB64url(iv) })));
});

test("detects a ciphertext swapped between two records (AAD binds the item id)", async () => {
  await unlockVault(MASTER, material.master);
  const e = await encryptPayload({ secret: "for item A" }, "item-A");
  await assert.rejects(decryptPayload(asRow("item-B", e)));
});

test("still reads legacy v1 items that were encrypted without AAD", async () => {
  const raw = await unwrapRawKey(MASTER, material.master);
  const key = await keyFromRaw(raw);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, new TextEncoder().encode(JSON.stringify({ old: true })));
  const row = { id: "legacy", encrypted_payload: toB64url(ct), payload_iv: toB64url(iv), enc_version: 1 };
  assert.deepEqual(await decryptPayload(row, key), { old: true });
});

test("rejects malformed or dangerous KDF parameters", async () => {
  const bad = [
    { ...DEFAULT_KDF, memorySize: 99999999 }, { ...DEFAULT_KDF, iterations: 1 }, { ...DEFAULT_KDF, iterations: 500 },
    { ...DEFAULT_KDF, algorithm: "PBKDF2" }, { ...DEFAULT_KDF, parallelism: 0 }, { ...DEFAULT_KDF, hashLength: 16 }, null
  ];
  for (const kdf of bad) assert.throws(() => assertSafeKdf(kdf));
  await assert.rejects(unlockVault(MASTER, { ...material.master, kdf: { ...DEFAULT_KDF, memorySize: 99999999 } }), /พารามิเตอร์/);
});

test("Recovery Key unwraps the same vault key; wrong key is rejected", async () => {
  const viaMaster = await unwrapRawKey(MASTER, material.master);
  const viaRecovery = await unwrapWithRecovery(material.recovery.recoveryKey, material.recovery);
  assert.deepEqual(viaRecovery, viaMaster);
  const other = (await createVaultMaterial(MASTER)).recovery.recoveryKey;
  await assert.rejects(unwrapWithRecovery(other, material.recovery), /Recovery Key/);
  assert.throws(() => parseRecoveryKey("too-short"));
});

test("changing the Master Password keeps the vault key, so existing items still decrypt", async () => {
  await unlockVault(MASTER, material.master);
  const e = await encryptPayload({ keep: "me" }, "item-K");
  const raw = await unwrapRawKey(MASTER, material.master);
  const NEW = "a completely different master phrase";
  const rewrapped = await wrapForMaster(raw, NEW);
  lockVault();
  await unlockVault(NEW, rewrapped);
  assert.deepEqual(await decryptPayload(asRow("item-K", e)), { keep: "me" });
  await assert.rejects(unlockVault(MASTER, rewrapped), /Master Password/);
});
