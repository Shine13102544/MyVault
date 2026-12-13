import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { startApp, api } from "./helpers.js";
import { loadConfig, validateConfig } from "../backend/config.js";
import { cspString } from "../backend/csp.js";
import { createDb, initDatabase } from "../backend/db.js";
import { createApp } from "../backend/app.js";
import { createLogger } from "../backend/logger.js";

const vercel = JSON.parse(fs.readFileSync(new URL("../vercel.json", import.meta.url), "utf8"));
const PEPPER = "0123456789abcdef0123456789abcdefQ7!x";

test("vercel.json serves the same CSP as Express, so static files are protected too", async (t) => {
  const norm = (v) => v.replace(/;\s*/g, "; ");
  const rule = vercel.headers.find(h => h.source.startsWith("/(("));
  const header = (name) => rule.headers.find(h => h.key === name)?.value;
  assert.equal(header("Content-Security-Policy"), cspString({ isProd: true }));
  assert.match(header("Content-Security-Policy"), /script-src 'self' 'wasm-unsafe-eval'/);
  assert.doesNotMatch(header("Content-Security-Policy"), /unsafe-inline|jsdelivr/);
  assert.equal(header("X-Content-Type-Options"), "nosniff");
  assert.match(header("Strict-Transport-Security"), /max-age=\d{7,}/);
  assert.equal(vercel.outputDirectory, "frontend");
  assert.deepEqual(vercel.rewrites, [{ source: "/api/:path*", destination: "/api" }]);
  assert.ok(vercel.crons.some(c => c.path === "/api/cron/housekeeping"));
  // the rule must not touch /api (Express sets its own headers there)
  assert.equal(new RegExp(`^${rule.source}$`).test("/api/health"), false);
  assert.equal(new RegExp(`^${rule.source}$`).test("/index.html"), true);
  // the live Express app sends the identical policy in production mode
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mv-prod-"));
  const cfg = loadConfig({ NODE_ENV: "production", APP_ORIGIN: "https://vault.example.com", TURSO_DATABASE_URL: `file:${dir}/p.db`, SESSION_PEPPER: PEPPER });
  const db = createDb(cfg); await initDatabase(db);
  const server = await new Promise(r => { const s = http.createServer(); createApp({ cfg, db, logger: createLogger("silent") }).then(app => { s.on("request", app); s.listen(0, "127.0.0.1", () => r(s)); }); });
  t.after(() => server.close());
  const res = await fetch(`http://127.0.0.1:${server.address().port}/api/health`);
  assert.equal(norm(res.headers.get("content-security-policy")), header("Content-Security-Policy"));
});

test("serverless handler: boots from environment variables, serves the API, rejects bad config", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mv-fn-"));
  Object.assign(process.env, { NODE_ENV: "test", TURSO_DATABASE_URL: `file:${dir}/f.db`, SESSION_PEPPER: PEPPER, APP_ORIGIN: "http://localhost:4000", VERCEL: "1", LOG_LEVEL: "silent" });
  const { default: handler } = await import("../api/index.js");
  const server = http.createServer((req, res) => handler(req, res)); await new Promise(r => server.listen(0, "127.0.0.1", r)); t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  assert.equal((await fetch(`${base}/api/health`)).status, 200);
  assert.equal((await fetch(`${base}/`)).status, 404, "static files are Vercel's job, not the function's");
  const bad = await fetch(`${base}/api/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", Origin: "https://evil.example", "X-MyVault-CSRF": "1" }, body: "{}" });
  assert.equal(bad.status, 403);
  delete process.env.VERCEL;
});

test("misconfiguration is caught before deploy", () => {
  const ok = { NODE_ENV: "production", APP_ORIGIN: "https://vault.example.com", TURSO_DATABASE_URL: "libsql://x.turso.io", TURSO_AUTH_TOKEN: "t".repeat(60), SESSION_PEPPER: PEPPER };
  assert.doesNotThrow(() => validateConfig(loadConfig(ok)));
  assert.throws(() => validateConfig(loadConfig({ ...ok, APP_ORIGIN: "https://localhost:3000" })), /localhost/);
  assert.throws(() => validateConfig(loadConfig({ ...ok, CRON_SECRET: "short" })), /CRON_SECRET/);
  assert.equal(loadConfig({ ...ok, VERCEL: "1" }).rateLimitStore, "db");
  assert.equal(loadConfig(ok).rateLimitStore, "memory");
});

test("rate limits are shared between instances when stored in the database", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mv-rl-"));
  const make = async () => {
    const cfg = loadConfig({ NODE_ENV: "test", APP_ORIGIN: "http://localhost:4000", TURSO_DATABASE_URL: `file:${dir}/r.db`, SESSION_PEPPER: PEPPER, RATE_LIMIT_STORE: "db" });
    const db = createDb(cfg); await initDatabase(db);
    const app = await createApp({ cfg, db, logger: createLogger("silent") });
    const server = await new Promise(r => { const s = app.listen(0, "127.0.0.1", () => r(s)); });
    return { server, base: `http://127.0.0.1:${server.address().port}`, cfg };
  };
  const A = await make(), B = await make(); t.after(() => { A.server.close(); B.server.close(); });
  const login = (inst) => fetch(`${inst.base}/api/auth/login`, { method: "POST", headers: { "Content-Type": "application/json", Origin: inst.cfg.appOrigin, "X-MyVault-CSRF": "1" }, body: JSON.stringify({ email: "ghost@example.com", password: "whatever-password-1" }) }).then(r => r.status);
  for (let i = 0; i < 7; i++) assert.equal(await login(A), 401);
  for (let i = 0; i < 5; i++) assert.equal(await login(B), 401);
  assert.equal(await login(B), 429, "13th attempt is blocked even though 7 happened on the other instance");
  assert.equal(await login(A), 429);
});

test("cron housekeeping needs the secret and removes expired rows", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mv-cron-"));
  const cfg = loadConfig({ NODE_ENV: "test", APP_ORIGIN: "http://localhost:4000", TURSO_DATABASE_URL: `file:${dir}/c.db`, SESSION_PEPPER: PEPPER, CRON_SECRET: "cron-secret-0123456789" });
  const db = createDb(cfg); await initDatabase(db);
  const app = await createApp({ cfg, db, logger: createLogger("silent") });
  const server = await new Promise(r => { const s = app.listen(0, "127.0.0.1", () => r(s)); }); t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  await db.execute({ sql: "INSERT INTO rate_limits (key, count, reset_at) VALUES ('old', 3, ?)", args: [Date.now() - 1000] });
  assert.equal((await fetch(`${base}/api/cron/housekeeping`)).status, 401);
  assert.equal((await fetch(`${base}/api/cron/housekeeping`, { headers: { Authorization: "Bearer wrong-wrong-wrong-wrong" } })).status, 401);
  const ok = await fetch(`${base}/api/cron/housekeeping`, { headers: { Authorization: `Bearer ${cfg.cronSecret}` } });
  assert.equal(ok.status, 200); assert.equal((await ok.json()).removed.rateLimits, 1);
  const off = await startApp(); t.after(off.close);
  assert.equal((await fetch(`${off.base}/api/cron/housekeeping`)).status, 404, "disabled without CRON_SECRET");
});
