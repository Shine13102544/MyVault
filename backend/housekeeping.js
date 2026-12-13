export async function housekeeping(db) {
  const now = new Date().toISOString();
  const s = await db.execute({ sql: "DELETE FROM sessions WHERE expires_at < ?", args: [now] });
  const a = await db.execute({ sql: "DELETE FROM activity_logs WHERE created_at < ?", args: [new Date(Date.now() - 180 * 24 * 3600 * 1000).toISOString()] });
  const r = await db.execute({ sql: "DELETE FROM rate_limits WHERE reset_at < ?", args: [Date.now()] });
  return { sessions: Number(s.rowsAffected), activity: Number(a.rowsAffected), rateLimits: Number(r.rowsAffected) };
}
