import test from "node:test";
import assert from "node:assert/strict";
import { startApp, api, LOGIN } from "./helpers.js";
import { loadConfig, validateConfig } from "../backend/config.js";
import { hotp, totpStep, base32Decode } from "../backend/totp.js";

const kdf = { algorithm: "Argon2id", iterations: 3, memorySize: 65536, parallelism: 1, hashLength: 32 };
const iv = "AAAAAAAAAAAAAAAA";

test("config validation refuses placeholder and weak secrets", () => {
  const ok = { NODE_ENV: "development", TURSO_DATABASE_URL: "file:x.db", SESSION_PEPPER: "0123456789abcdef0123456789abcdefQ7!x" };
  assert.doesNotThrow(() => validateConfig(loadConfig(ok)));
  assert.throws(() => validateConfig(loadConfig({ ...ok, SESSION_PEPPER: "replace-with-a-long-random-secret" })), /placeholder/);
  assert.throws(() => validateConfig(loadConfig({ ...ok, SESSION_PEPPER: "short" })), /32/);
  assert.throws(() => validateConfig(loadConfig({ ...ok, SESSION_PEPPER: "a".repeat(40) })), /weak/);
  assert.throws(() => validateConfig(loadConfig({ ...ok, NODE_ENV: "production", APP_ORIGIN: "http://example.com" })), /https/);
});

test("auth, CSRF and tenant isolation", async (t) => {
  const app = await startApp(); t.after(app.close);
  const alice = await app.addUser("alice@example.com");
  const bob = await app.addUser("bob@example.com", "bobs-own-long-login-pass-9");
  const a = api(app), b = api(app);

  assert.equal((await a.get("/api/platforms")).status, 401);
  assert.equal((await a.post("/api/auth/login", { email: "alice@example.com", password: LOGIN }, { origin: null })).status, 403, "missing Origin is rejected");
  assert.equal((await a.post("/api/auth/login", { email: "alice@example.com", password: LOGIN }, { csrf: false })).status, 403, "missing CSRF header is rejected");
  assert.equal((await a.post("/api/auth/login", { email: "alice@example.com", password: LOGIN }, { origin: "https://evil.example" })).status, 403);
  assert.equal((await a.login("alice@example.com", "wrong-password-xxxxxxxx")).status, 401);
  assert.equal((await a.login("nobody@example.com", "wrong-password-xxxxxxxx")).status, 401);
  assert.equal((await a.login("alice@example.com")).status, 200);
  assert.equal((await b.login("bob@example.com", "bobs-own-long-login-pass-9")).status, 200);

  const env = await a.get("/api/vault/key-envelope");
  assert.equal(env.json.envelope.wrappedKey, alice.envelope.wrappedKey);
  assert.equal(env.json.envelope.hasRecovery, true);

  const plat = (await a.post("/api/platforms", { name: "GitHub", websiteUrl: "https://github.com" })).json.platform;
  assert.equal((await a.post("/api/platforms", { name: "Bad", websiteUrl: "javascript:alert(1)" })).status, 400);
  assert.equal((await a.post("/api/platforms", { name: "NAS", websiteUrl: "http://192.168.1.10" })).status, 201, "http on private network is allowed");
  assert.equal((await a.post("/api/platforms", { name: "Plain", websiteUrl: "http://example.com" })).status, 400);

  const item = { id: "item-alice-1", platformId: plat.id, encryptedPayload: "Zm9v", iv, encVersion: 2 };
  assert.equal((await a.post("/api/vault/items", item)).status, 200);
  assert.equal((await a.post("/api/vault/items", { ...item, iv: "bad iv!" })).status, 400);

  // Bob cannot see, overwrite (even with the same id), or delete Alice's data.
  assert.equal((await b.get("/api/vault/items")).json.items.length, 0);
  assert.equal((await b.post("/api/vault/items", { ...item, platformId: null, encryptedPayload: "ZXZpbA" })).status, 200);
  assert.equal((await b.post("/api/vault/items/bulk", { items: [{ ...item, platformId: plat.id, encryptedPayload: "ZXZpbA" }] })).status, 200);
  await b.del("/api/vault/items/item-alice-1");
  await b.del(`/api/platforms/${plat.id}`);
  const mine = (await a.get("/api/vault/items")).json.items;
  assert.equal(mine.length, 1);
  assert.equal(mine[0].encrypted_payload, "Zm9v", "Alice's ciphertext untouched");
  assert.equal(mine[0].enc_version, 2);
  assert.equal((await b.put(`/api/platforms/${plat.id}`, { name: "Hacked" })).status, 404);

  // Bob cannot attach his item to Alice's platform
  assert.equal((await b.post("/api/vault/items", { id: "bob-1", platformId: plat.id, encryptedPayload: "eA", iv })).status, 400);

  // Bulk import works and is capped
  const bulk = Array.from({ length: 3 }, (_, i) => ({ id: `bulk-${i}`, platformId: null, encryptedPayload: "eHg", iv, encVersion: 2 }));
  assert.equal((await a.post("/api/vault/items/bulk", { items: bulk })).json.count, 3);
  assert.equal((await a.post("/api/vault/items/bulk", { items: [] })).status, 400);

  assert.equal((await a.post("/api/auth/logout")).status, 200);
  assert.equal((await a.get("/api/auth/me")).status, 401);
});

test("master password change and recovery key require the login password", async (t) => {
  const app = await startApp(); t.after(app.close);
  await app.addUser();
  const a = api(app); await a.login();
  const body = { salt: "AAAAAAAAAAAAAAAAAAAAAA", kdf, wrappedKey: "A".repeat(64), iv };
  assert.equal((await a.post("/api/vault/rewrap", { ...body, loginPassword: "nope-nope-nope-nope" })).status, 403);
  assert.equal((await a.post("/api/vault/rewrap", { ...body, loginPassword: LOGIN })).status, 200);
  assert.equal((await a.post("/api/vault/rewrap", { ...body, loginPassword: LOGIN, kdf: { ...kdf, memorySize: 8 } })).status, 400, "weak KDF refused");
  assert.equal((await a.post("/api/vault/recovery", { wrappedKey: "A".repeat(64), iv, loginPassword: "nope-nope-nope-nope" })).status, 403);
  assert.equal((await a.get("/api/vault/recovery-envelope")).status, 200);
  const act = (await a.get("/api/activity")).json.activity.map(x => x.action);
  assert.ok(act.includes("master_password_changed") && act.includes("login_ok"));
});

test("two-factor login with TOTP, replay protection and one-time backup codes", async (t) => {
  const app = await startApp(); t.after(app.close);
  await app.addUser();
  const a = api(app); await a.login();

  assert.equal((await a.post("/api/account/2fa/setup", { loginPassword: "wrong-wrong-wrong-wrong" })).status, 403);
  const setup = (await a.post("/api/account/2fa/setup", { loginPassword: LOGIN })).json;
  assert.match(setup.uri, /^otpauth:\/\/totp\//);
  assert.equal((await a.post("/api/account/2fa/enable", { code: "000000" })).status, 400);
  const step = totpStep();
  const enable = await a.post("/api/account/2fa/enable", { code: hotp(setup.secret, step) });
  assert.equal(enable.status, 200);
  assert.equal(enable.json.backupCodes.length, 10);

  const login = await a.login();
  assert.equal(login.json.needs2fa, true);
  assert.equal(login.headers.get("set-cookie"), null, "no session before the second factor");
  const challenge = login.json.challenge;
  assert.equal((await a.post("/api/auth/login/2fa", { challenge, code: "123456" })).status, 401);
  assert.equal((await a.post("/api/auth/login/2fa", { challenge: "xxxxxxxxxx.yyyyyyyyyy", code: "123456" })).status, 401);
  // the code that enabled 2FA cannot be replayed...
  assert.equal((await a.post("/api/auth/login/2fa", { challenge, code: hotp(setup.secret, step) })).status, 401);
  // ...but the next time-step is accepted.
  assert.equal((await a.post("/api/auth/login/2fa", { challenge, code: hotp(setup.secret, step + 1) })).status, 200);
  assert.equal((await a.get("/api/auth/me")).json.user.totpEnabled, true);

  const b = api(app);
  const ch2 = (await b.login()).json.challenge;
  const code = enable.json.backupCodes[0];
  assert.equal((await b.post("/api/auth/login/2fa", { challenge: ch2, code })).status, 200);
  const c = api(app);
  const ch3 = (await c.login()).json.challenge;
  assert.equal((await c.post("/api/auth/login/2fa", { challenge: ch3, code })).status, 401, "backup code is single-use");

  assert.equal((await a.post("/api/account/2fa/disable", { loginPassword: LOGIN, code: "000000" })).status, 403);
});

test("TOTP implementation matches RFC 6238 test vectors", () => {
  const secret = Buffer.from("12345678901234567890");
  const enc = (buf) => { const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, v = 0, o = ""; for (const x of buf) { v = (v << 8) | x; bits += 8; while (bits >= 5) { o += A[(v >>> (bits - 5)) & 31]; bits -= 5; } } return o; };
  assert.deepEqual(base32Decode(enc(secret)), secret);
  assert.equal(hotp(enc(secret), 59 / 30 | 0, 8), "94287082");
  assert.equal(hotp(enc(secret), 1111111109 / 30 | 0, 8), "07081804");
});

test("malformed input is handled cleanly", async (t) => {
  const app = await startApp(); t.after(app.close);
  const res = await fetch(app.base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: app.cfg.appOrigin, "X-MyVault-CSRF": "1" }, body: "{not json" });
  assert.equal(res.status, 400);
  assert.equal((await fetch(app.base + "/api/health")).status, 200);
  assert.equal((await fetch(app.base + "/api/nope")).status, 404);
  const h = (await fetch(app.base + "/")).headers;
  assert.match(h.get("content-security-policy"), /script-src 'self' 'wasm-unsafe-eval'/);
  assert.doesNotMatch(h.get("content-security-policy"), /jsdelivr|unsafe-inline/);
});
