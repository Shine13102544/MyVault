import { loadConfig, validateConfig } from "./config.js";
import { createLogger } from "./logger.js";
import { createDb, initDatabase } from "./db.js";
import { createApp } from "./app.js";
import { housekeeping as runHousekeeping } from "./housekeeping.js";

const cfg = loadConfig();
const logger = createLogger(cfg.logLevel);
validateConfig(cfg);

const db = createDb(cfg);
await initDatabase(db);
let reportError = () => {};
if (cfg.sentryDsn) {
  // Optional error reporting. Everything that could identify a person or contain vault data is stripped before sending.
  const Sentry = await import("@sentry/node").catch(() => null);
  if (Sentry) {
    Sentry.init({ dsn: cfg.sentryDsn, sendDefaultPii: false, tracesSampleRate: 0, maxBreadcrumbs: 0, integrations: (d) => d.filter(i => !/Http|Console|Context|LocalVariables/i.test(i.name)),
      beforeSend(event) { delete event.request; delete event.user; delete event.extra; delete event.contexts; event.breadcrumbs = []; return event; } });
    reportError = (e) => Sentry.captureException(e);
    logger.info("Sentry error reporting enabled (scrubbed)");
  } else logger.warn("SENTRY_DSN set but @sentry/node is not installed");
}
const app = await createApp({ cfg, db, logger, reportError });
const server = app.listen(cfg.port, () => logger.info({ port: cfg.port, origin: cfg.appOrigin }, "MyVault running"));

const housekeeping = () => runHousekeeping(db).catch((e) => logger.warn({ err: e.message }, "housekeeping failed"));
await housekeeping();
const timer = setInterval(housekeeping, 60 * 60 * 1000);
timer.unref();

function shutdown(signal) {
  logger.info({ signal }, "shutting down");
  clearInterval(timer);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
