import express from "express";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import { hashPassword, verifyPassword } from "./passhash.js";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { makeRequireAuth, makeCsrfGuard } from "./middleware.js";
import { authRoutes } from "./routes/auth.js";
import { vaultRoutes } from "./routes/vault.js";
import { accountRoutes } from "./routes/account.js";
import { passkeyRoutes } from "./routes/passkeys.js";
import { attachmentRoutes } from "./routes/attachments.js";
import { faviconRoutes } from "./routes/favicon.js";
import { cspDirectives } from "./csp.js";
import { housekeeping } from "./housekeeping.js";
import { safeEqual } from "./security.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND = path.join(__dirname, "../frontend");
const BULK_PATHS = new Set(["/api/vault/items/bulk", "/api/platforms/bulk", "/api/attachments"]);

export async function createApp({ cfg, db, logger, reportError = () => {}, fetchIcon, serveStatic = true }) {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", cfg.trustProxy);

  // One Argon2 verification target for unknown e-mails, so login timing does not leak which accounts exist.
  const dummyHash = await hashPassword(crypto.randomBytes(16).toString("hex"));

  app.use(helmet({
    contentSecurityPolicy: { useDefaults: false, directives: cspDirectives(cfg) },
    referrerPolicy: { policy: "no-referrer" },
    crossOriginEmbedderPolicy: false,
    strictTransportSecurity: cfg.isProd ? { maxAge: 31536000, includeSubDomains: true } : false
  }));
  app.use((_req, res, next) => {
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
    next();
  });

  app.use((req, res, next) => {
    const started = process.hrtime.bigint();
    res.on("finish", () => {
      if (req.path.startsWith("/api/")) {
        logger.info({ method: req.method, path: req.path, status: res.statusCode, ms: Number(process.hrtime.bigint() - started) / 1e6 | 0 }, "request");
      }
    });
    next();
  });
  app.use("/api", (_req, res, next) => { res.setHeader("Cache-Control", "no-store"); next(); });

  const smallJson = express.json({ limit: "256kb" });
  app.use((req, res, next) => (BULK_PATHS.has(req.path) ? next() : smallJson(req, res, next)));
  app.use(cookieParser());
  app.use("/api", makeCsrfGuard(cfg, logger));
  app.use("/api", rateLimit({ windowMs: 15 * 60 * 1000, limit: 600, standardHeaders: "draft-7", legacyHeaders: false, message: { error: "คำขอมากเกินไป กรุณารอสักครู่" } }));

  const requireAuth = makeRequireAuth(db, cfg);

  app.get("/api/health", async (_req, res) => {
    try { await db.execute("SELECT 1"); res.json({ ok: true, app: "MyVault", db: "up" }); }
    catch { res.status(503).json({ ok: false, db: "down" }); }
  });

  // Scheduled cleanup (Vercel Cron sends "Authorization: Bearer $CRON_SECRET"). Disabled unless CRON_SECRET is set.
  app.get("/api/cron/housekeeping", async (req, res, next) => {
    try {
      if (!cfg.cronSecret) return res.status(404).json({ error: "ไม่พบ endpoint" });
      const given = (req.get("authorization") || "").replace(/^Bearer /, "");
      if (!safeEqual(given, cfg.cronSecret)) return res.status(401).json({ error: "unauthorized" });
      res.json({ ok: true, removed: await housekeeping(db) });
    } catch (e) { next(e); }
  });

  app.use("/api/auth", authRoutes({ db, cfg, requireAuth, dummyHash }));
  app.use("/api/account", accountRoutes({ db, cfg, requireAuth }));
  app.use("/api/account", passkeyRoutes({ db, cfg, requireAuth }));
  app.use("/api", attachmentRoutes({ db, cfg, requireAuth }));
  app.use("/api", faviconRoutes({ requireAuth, fetchIcon }));
  app.use("/api", vaultRoutes({ db, cfg, requireAuth }));
  app.use("/api", (_req, res) => res.status(404).json({ error: "ไม่พบ endpoint" }));

  if (!serveStatic) return app.use((_req, res) => res.status(404).json({ error: "ไม่พบหน้านี้" })), finish(app, logger, reportError);
  app.use(express.static(FRONTEND, {
    etag: true,
    maxAge: cfg.isProd ? "1h" : 0,
    setHeaders(res, file) { if (file.endsWith("sw.js")) res.setHeader("Cache-Control", "no-cache"); }
  }));
  app.get("/{*splat}", (_req, res) => res.sendFile(path.join(FRONTEND, "index.html")));

  return finish(app, logger, reportError);
}

function finish(app, logger, reportError) {
  app.use((err, _req, res, _next) => {
    if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "รูปแบบข้อมูลไม่ถูกต้อง" });
    if (err?.type === "entity.too.large") return res.status(413).json({ error: "ข้อมูลมีขนาดใหญ่เกินไป" });
    logger.error({ err: err?.message || "unknown error" }, "unhandled error"); // message only: no stack, no request data
    reportError(err);
    res.status(500).json({ error: "เกิดข้อผิดพลาดภายในระบบ กรุณาลองใหม่" });
  });

  return app;
}
