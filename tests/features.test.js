import test from "node:test";
import assert from "node:assert/strict";
import { startApp, api, LOGIN } from "./helpers.js";
import { isPrivateAddress } from "../backend/security.js";

const iv = "AAAAAAAAAAAAAAAA";
const blob = (n = 100) => "A".repeat(n);

test("attachments: stored as ciphertext, isolated per user, limited per item, removed with the item", async (t) => {
  const app = await startApp(); t.after(app.close);
  await app.addUser("a@example.com"); await app.addUser("b@example.com", "bobs-own-long-login-pass-9");
  const a = api(app), b = api(app);
  await a.login("a@example.com"); await b.login("b@example.com", "bobs-own-long-login-pass-9");
  await a.post("/api/vault/items", { id: "it1", encryptedPayload: "eA", iv, encVersion: 2 });
  assert.equal((await a.post("/api/attachments", { id: "f1", itemId: "it1", encryptedBlob: blob(), iv, size: 80 })).status, 200);
  assert.equal((await a.post("/api/attachments", { id: "fx", itemId: "nope", encryptedBlob: blob(), iv, size: 1 })).status, 404);
  assert.equal((await b.post("/api/attachments", { id: "fb", itemId: "it1", encryptedBlob: blob(), iv, size: 1 })).status, 404, "cannot attach to someone else's item");
  assert.equal((await b.get("/api/attachments/f1")).status, 404, "cannot read someone else's file");
  assert.equal((await a.get("/api/attachments/f1")).json.attachment.encryptedBlob, blob());
  assert.equal((await a.post("/api/attachments", { id: "big", itemId: "it1", encryptedBlob: blob(), iv, size: 2_000_000 })).status, 400);
  for (let i = 2; i <= 8; i++) assert.equal((await a.post("/api/attachments", { id: `f${i}`, itemId: "it1", encryptedBlob: blob(), iv, size: 80 })).status, 200);
  assert.equal((await a.post("/api/attachments", { id: "f9", itemId: "it1", encryptedBlob: blob(), iv, size: 80 })).status, 400, "max 8 per item");
  await b.del("/api/attachments/f1");
  assert.equal((await a.get("/api/attachments/f1")).status, 200, "other user's delete is a no-op");
  await a.del("/api/vault/items/it1");
  assert.equal((await a.get("/api/attachments/f1")).status, 404, "deleted with the item");
});

test("favicon proxy: validates hosts, blocks private addresses, caches, authenticated only", async (t) => {
  let calls = 0;
  const app = await startApp({ fetchIcon: async (host) => { calls++; return host === "github.com" ? { type: "image/png", body: Buffer.from([137, 80, 78, 71]) } : null; } });
  t.after(app.close);
  await app.addUser(); const a = api(app);
  assert.equal((await fetch(app.base + "/api/favicon?host=github.com")).status, 401);
  await a.login();
  for (const bad of ["localhost", "127.0.0.1", "192.168.1.1", "evil.com/../x", "a b.com", "x", "http://x.com", ""]) assert.equal((await a.get(`/api/favicon?host=${encodeURIComponent(bad)}`)).status, 400, bad);
  assert.equal((await a.get("/api/favicon?host=nothere.example.com")).status, 404);
  const cookie = (await fetch(app.base + "/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json", Origin: app.cfg.appOrigin, "X-MyVault-CSRF": "1" }, body: JSON.stringify({ email: "owner@example.com", password: LOGIN }) })).headers.get("set-cookie").split(";")[0];
  const ok = await fetch(app.base + "/api/favicon?host=github.com", { headers: { Cookie: cookie } });
  assert.equal(ok.status, 200); assert.equal(ok.headers.get("content-type"), "image/png");
  await fetch(app.base + "/api/favicon?host=github.com", { headers: { Cookie: cookie } });
  assert.equal(calls, 2, "github fetched once, cached for the second request (+1 for the 404 host)");
});

test("SSRF guard recognises non-public addresses", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.5.5", "172.31.255.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "224.0.0.1"]) assert.equal(isPrivateAddress(ip), true, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "93.184.216.34", "2606:4700::1111"]) assert.equal(isPrivateAddress(ip), false, ip);
});

test("extension tokens are read-only, revocable, and cannot mint more tokens", async (t) => {
  const app = await startApp(); t.after(app.close);
  await app.addUser(); const a = api(app); await a.login();
  assert.equal((await a.post("/api/account/api-tokens", { loginPassword: "wrong-wrong-wrong", name: "x" })).status, 403);
  const { token, id } = (await a.post("/api/account/api-tokens", { loginPassword: LOGIN, name: "Chrome" })).json;
  assert.match(token, /^mvx_/);
  await a.post("/api/vault/items", { id: "it1", encryptedPayload: "eA", iv, encVersion: 2 });
  const call = (method, path, body) => fetch(app.base + path, { method, headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Origin: app.cfg.appOrigin, "X-MyVault-CSRF": "1" }, body: body && JSON.stringify(body) });
  assert.equal((await call("GET", "/api/vault/items")).status, 200);
  assert.equal((await call("GET", "/api/vault/key-envelope")).status, 200);
  assert.equal((await call("GET", "/api/platforms")).status, 200);
  assert.equal((await call("POST", "/api/vault/items", { id: "x", encryptedPayload: "eA", iv })).status, 403);
  assert.equal((await call("DELETE", "/api/vault/items/it1")).status, 403);
  assert.equal((await call("GET", "/api/activity")).status, 403, "no access to activity");
  assert.equal((await call("GET", "/api/account/api-tokens")).status, 403, "cannot list/create tokens");
  assert.equal((await fetch(app.base + "/api/vault/items", { headers: { Authorization: "Bearer mvx_forged" } })).status, 401);
  await a.post(`/api/account/api-tokens/${id}/delete`, {});
  assert.equal((await call("GET", "/api/vault/items")).status, 401, "revoked");
});

test("passkey endpoints require the login password and a valid challenge", async (t) => {
  const app = await startApp(); t.after(app.close);
  await app.addUser(); const a = api(app); await a.login();
  assert.equal((await a.post("/api/account/passkeys/register/options", { loginPassword: "nope-nope-nope-1" })).status, 403);
  const opt = await a.post("/api/account/passkeys/register/options", { loginPassword: LOGIN });
  assert.equal(opt.status, 200);
  assert.equal(opt.json.options.rp.id, "localhost");
  assert.equal((await a.post("/api/account/passkeys/register/verify", { token: "x".repeat(20), response: {} })).status, 400);
  assert.equal((await a.post("/api/account/passkeys/register/verify", { token: opt.json.token, response: { id: "x", rawId: "x", type: "public-key", response: {}, clientExtensionResults: {} } })).status, 400, "garbage attestation rejected");
  assert.deepEqual((await a.get("/api/account/passkeys")).json.passkeys, []);
});
