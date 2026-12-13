import { createClient } from "@libsql/client";
import { migrate } from "./migrations.js";

export function createDb(cfg) {
  if (!cfg.tursoUrl) throw new Error("Missing TURSO_DATABASE_URL. Check your .env file.");
  return createClient({ url: cfg.tursoUrl, authToken: cfg.tursoToken || undefined });
}

export async function initDatabase(db) {
  await migrate(db);
}
