import "dotenv/config";

const PLACEHOLDER = /(replace|change[-_ ]?me|example|your[-_ ]|secret-here|placeholder|password)/i;

export function loadConfig(env = process.env) {
  // Every Vercel deployment is served over HTTPS behind Vercel's proxy, so it always counts as production.
  const onVercel = !!env.VERCEL;
  const isProd = env.NODE_ENV === "production" || onVercel;
  const port = Number(env.PORT || 3000);
  const appOrigin = (env.APP_ORIGIN || `http://localhost:${port}`).replace(/\/+$/, "");
  const trustRaw = env.TRUST_PROXY;
  const trustProxy = trustRaw === undefined || trustRaw === ""
    ? (isProd ? 1 : false)
    : (trustRaw === "true" ? true : trustRaw === "false" ? false : Number.isNaN(Number(trustRaw)) ? trustRaw : Number(trustRaw));
  return {
    isProd,
    port,
    appOrigin,
    trustProxy,
    logLevel: env.LOG_LEVEL || (isProd ? "info" : "debug"),
    tursoUrl: env.TURSO_DATABASE_URL || "",
    tursoToken: env.TURSO_AUTH_TOKEN || "",
    pepper: env.SESSION_PEPPER || "",
    sentryDsn: env.SENTRY_DSN || "",
    cronSecret: env.CRON_SECRET || "",
    rateLimitStore: env.RATE_LIMIT_STORE || (env.VERCEL ? "db" : "memory"),
    rpId: new URL(appOrigin).hostname,
    setupPhrase: env.SETUP_CONFIRMATION || "",
    sessionMs: 7 * 24 * 60 * 60 * 1000,
    cookieName: isProd ? "__Host-myvault_session" : "myvault_session"
  };
}

/** Throws a readable error when the configuration is unsafe to run with. */
export function validateConfig(cfg) {
  const problems = [];
  if (!cfg.tursoUrl) problems.push("TURSO_DATABASE_URL is missing.");
  if (cfg.tursoUrl && !cfg.tursoUrl.startsWith("file:") && !cfg.tursoToken) problems.push("TURSO_AUTH_TOKEN is missing.");
  if (cfg.tursoToken && PLACEHOLDER.test(cfg.tursoToken)) problems.push("TURSO_AUTH_TOKEN still looks like the .env.example placeholder.");
  const p = cfg.pepper;
  if (p.length < 32) problems.push("SESSION_PEPPER must be at least 32 characters.");
  else if (PLACEHOLDER.test(p) || new Set(p).size < 10) problems.push("SESSION_PEPPER looks like a placeholder or a weak value. Generate one with: npm run gen:pepper");
  if (cfg.isProd && !cfg.appOrigin.startsWith("https://")) problems.push("APP_ORIGIN must be an https:// origin in production.");
  if (cfg.isProd && /^https:\/\/(localhost|127\.0\.0\.1)/.test(cfg.appOrigin)) problems.push("APP_ORIGIN still points at localhost. Set it to your real public address.");
  if (cfg.cronSecret && cfg.cronSecret.length < 16) problems.push("CRON_SECRET must be at least 16 characters.");
  if (problems.length) throw new Error("Unsafe configuration:\n - " + problems.join("\n - "));
}
