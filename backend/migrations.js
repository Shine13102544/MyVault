// Append-only list. Never edit a migration that has shipped; add a new one instead.
export const migrations = [
  {
    id: 1,
    name: "initial schema",
    statements: [
      `CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        login_password_hash TEXT NOT NULL,
        vault_salt TEXT NOT NULL,
        vault_kdf_json TEXT NOT NULL,
        wrapped_vault_key TEXT NOT NULL,
        wrapped_vault_key_iv TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_seen_at TEXT NOT NULL
      )`,
      `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
      `CREATE TABLE IF NOT EXISTS platforms (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        website_url TEXT NOT NULL DEFAULT '',
        icon_key TEXT NOT NULL DEFAULT 'globe',
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS vault_items (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        platform_id TEXT REFERENCES platforms(id) ON DELETE SET NULL,
        encrypted_payload TEXT NOT NULL,
        payload_iv TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
      `CREATE INDEX IF NOT EXISTS idx_vault_items_user ON vault_items(user_id)`,
      `CREATE TABLE IF NOT EXISTS activity_logs (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        target_id TEXT,
        created_at TEXT NOT NULL
      )`
    ]
  },
  {
    id: 2,
    name: "2FA, recovery key, AAD versioning, activity metadata",
    statements: [
      `ALTER TABLE users ADD COLUMN totp_secret_enc TEXT`,
      `ALTER TABLE users ADD COLUMN totp_pending_enc TEXT`,
      `ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0`,
      `ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,
      `ALTER TABLE users ADD COLUMN totp_backup_hashes TEXT`,
      `ALTER TABLE users ADD COLUMN recovery_wrapped_key TEXT`,
      `ALTER TABLE users ADD COLUMN recovery_iv TEXT`,
      `ALTER TABLE users ADD COLUMN last_backup_at TEXT`,
      `ALTER TABLE vault_items ADD COLUMN enc_version INTEGER NOT NULL DEFAULT 1`,
      `ALTER TABLE activity_logs ADD COLUMN meta TEXT`,
      `CREATE INDEX IF NOT EXISTS idx_activity_user_created ON activity_logs(user_id, created_at)`,
      `CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at)`
    ]
  }
  ,{
    id: 3,
    name: "attachments, passkeys, extension tokens",
    statements: [
      `CREATE TABLE IF NOT EXISTS attachments (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, item_id TEXT NOT NULL,
        encrypted_blob TEXT NOT NULL, iv TEXT NOT NULL, size INTEGER NOT NULL, created_at TEXT NOT NULL)`,
      `CREATE INDEX IF NOT EXISTS idx_attachments_item ON attachments(user_id, item_id)`,
      `CREATE TABLE IF NOT EXISTS passkeys (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, credential_id TEXT NOT NULL UNIQUE,
        public_key TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0, transports TEXT, name TEXT NOT NULL,
        prf_salt TEXT NOT NULL, prf_wrapped_key TEXT, prf_iv TEXT, created_at TEXT NOT NULL, last_used_at TEXT)`,
      `CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id)`,
      `CREATE TABLE IF NOT EXISTS api_tokens (
        id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL, created_at TEXT NOT NULL, last_used_at TEXT)`
    ]
  }
  ,{
    id: 4,
    name: "shared rate limits",
    statements: [
      `CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, count INTEGER NOT NULL, reset_at INTEGER NOT NULL)`,
      `CREATE INDEX IF NOT EXISTS idx_rate_limits_reset ON rate_limits(reset_at)`
    ]
  }
];

export async function migrate(db) {
  await db.execute(`CREATE TABLE IF NOT EXISTS schema_migrations (id INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)`);
  const done = new Set((await db.execute("SELECT id FROM schema_migrations")).rows.map(r => Number(r.id)));
  for (const m of migrations) {
    if (done.has(m.id)) continue;
    await db.batch([
      ...m.statements,
      { sql: "INSERT INTO schema_migrations (id, name, applied_at) VALUES (?, ?, ?)", args: [m.id, m.name, new Date().toISOString()] }
    ], "write");
  }
}
