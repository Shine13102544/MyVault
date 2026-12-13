import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hashPassword, verifyPassword } from "../backend/passhash.js";
import { loadConfig } from "../backend/config.js";
import { createDb, initDatabase } from "../backend/db.js";
import { createApp } from "../backend/app.js";
import { createLogger } from "../backend/logger.js";
import { createVaultMaterial } from "../frontend/js/crypto.js";
import { makeId, nowIso } from "../backend/security.js";

export const MASTER = "correct horse battery staple long";
export const LOGIN = "a-long-login-password-123";

export async function startApp(extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "myvault-"));
  const cfg = loadConfig({
    NODE_ENV: "test", PORT: "0", APP_ORIGIN: "http://localhost:4000",
    TURSO_DATABASE_URL: `file:${path.join(dir, "test.db")}`,
    SESSION_PEPPER: "0123456789abcdef0123456789abcdefQ7!x"
  });
  const db = createDb(cfg);
  await initDatabase(db);
  const app = await createApp({ cfg, db, logger: createLogger("silent"), ...extra });
  const server = await new Promise(res => { const s = app.listen(0, "127.0.0.1", () => res(s)); });
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    cfg, db, base,
    close: () => new Promise(res => server.close(res)),
    async addUser(email = "owner@example.com", loginPassword = LOGIN, master = MASTER) {
      const id = makeId();
      const { master: m, recovery } = await createVaultMaterial(master);
      await db.execute({
        sql: `INSERT INTO users (id, email, login_password_hash, vault_salt, vault_kdf_json, wrapped_vault_key, wrapped_vault_key_iv,
              recovery_wrapped_key, recovery_iv, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        args: [id, email, await hashPassword(loginPassword),
          m.salt, JSON.stringify(m.kdf), m.wrappedKey, m.iv, recovery.wrappedKey, recovery.iv, nowIso()]
      });
      return { id, envelope: m, recovery };
    },
    client() {
      let cookie = "";
      return {
        async req(method, url, body, { csrf = true, origin = cfg.appOrigin } = {}) {
          const headers = { "Content-Type": "application/json" };
          if (cookie) headers.Cookie = cookie;
          if (origin) headers.Origin = origin;
          if (csrf) headers["X-MyVault-CSRF"] = "1";
          const res = await fetch(base + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
          const set = res.headers.get("set-cookie");
          if (set) cookie = set.split(";")[0].includes("=") && !/Expires=Thu, 01 Jan 1970/.test(set) ? set.split(";")[0] : "";
          return { status: res.status, headers: res.headers, json: await res.json().catch(() => ({})) };
        }
      };
    }
  };
}

export function api(app) {
  const c = app.client();
  const call = (m, u, b, o) => c.req(m, u, b, o);
  return {
    get: (u) => call("GET", u),
    post: (u, b, o) => call("POST", u, b, o),
    put: (u, b) => call("PUT", u, b),
    del: (u) => call("DELETE", u),
    login: (email = "owner@example.com", password = LOGIN) => call("POST", "/api/auth/login", { email, password })
  };
}
