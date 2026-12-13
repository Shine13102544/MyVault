// Vercel serverless entry. Static files are served by Vercel's CDN (see vercel.json); everything under /api lands here.
// The Express app is built once per warm instance; a cold start only pays for config + migration check.
import { loadConfig, validateConfig } from "../backend/config.js";
import { createLogger } from "../backend/logger.js";
import { createDb, initDatabase } from "../backend/db.js";
import { createApp } from "../backend/app.js";

let ready;
async function build() {
  const cfg = loadConfig();
  validateConfig(cfg);
  const logger = createLogger(cfg.logLevel);
  const db = createDb(cfg);
  await initDatabase(db);
  let reportError = () => {};
  if (cfg.sentryDsn) {
    const Sentry = await import("@sentry/node").catch(() => null);
    if (Sentry) {
      Sentry.init({ dsn: cfg.sentryDsn, sendDefaultPii: false, tracesSampleRate: 0, maxBreadcrumbs: 0, integrations: (d) => d.filter(i => !/Http|Console|Context|LocalVariables/i.test(i.name)),
        beforeSend(event) { delete event.request; delete event.user; delete event.extra; delete event.contexts; event.breadcrumbs = []; return event; } });
      reportError = (e) => { Sentry.captureException(e); return Sentry.flush(2000); };
    }
  }
  return createApp({ cfg, db, logger, reportError, serveStatic: false });
}

export default async function handler(req, res) {
  try {
    ready ??= build().catch((e) => { ready = undefined; throw e; }); // retry on the next request if startup failed
    return (await ready)(req, res);
  } catch (e) {
    console.error("startup failed:", e.message); // message only; never log config values
    res.statusCode = 500; res.setHeader("Content-Type", "application/json");
    res.end(JSON.stringify({ error: "เซิร์ฟเวอร์ตั้งค่าไม่ถูกต้อง ตรวจสอบ Environment Variables ใน Vercel" }));
  }
}
