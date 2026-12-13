// Rate-limit counters kept in the database so every serverless instance (or process) shares one view.
export class DbStore {
  constructor(db, prefix) { this.db = db; this.prefix = prefix; this.localKeys = false; }
  init(options) { this.windowMs = options.windowMs; }
  async increment(key) {
    const k = this.prefix + key, now = Date.now(), resetAt = now + this.windowMs;
    const r = await this.db.execute({
      sql: `INSERT INTO rate_limits (key, count, reset_at) VALUES (?, 1, ?)
            ON CONFLICT(key) DO UPDATE SET
              count = CASE WHEN reset_at <= ? THEN 1 ELSE count + 1 END,
              reset_at = CASE WHEN reset_at <= ? THEN ? ELSE reset_at END
            RETURNING count, reset_at`,
      args: [k, resetAt, now, now, resetAt]
    });
    return { totalHits: Number(r.rows[0].count), resetTime: new Date(Number(r.rows[0].reset_at)) };
  }
  async decrement(key) { await this.db.execute({ sql: "UPDATE rate_limits SET count = MAX(0, count - 1) WHERE key = ?", args: [this.prefix + key] }); }
  async resetKey(key) { await this.db.execute({ sql: "DELETE FROM rate_limits WHERE key = ?", args: [this.prefix + key] }); }
}
