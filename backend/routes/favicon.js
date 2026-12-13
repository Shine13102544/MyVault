import { Router } from "express";
import https from "node:https";
import dns from "node:dns";
import rateLimit from "express-rate-limit";
import { isPrivateAddress } from "../security.js";

const MAX_BYTES = 64 * 1024;
const HOST_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/;

/** https GET that refuses to connect to private/loopback/link-local addresses (checked on the address actually used). */
function safeLookup(hostname, options, cb) {
  dns.lookup(hostname, { ...options, all: false }, (err, address, family) => {
    if (err) return cb(err);
    if (isPrivateAddress(address)) return cb(new Error("blocked address"));
    cb(null, address, family);
  });
}
export function fetchIconFromNetwork(host) {
  return new Promise((resolve) => {
    const req = https.get({ host, path: "/favicon.ico", port: 443, lookup: safeLookup, timeout: 3000, headers: { "User-Agent": "MyVault-favicon", Accept: "image/*" } }, (res) => {
      const type = String(res.headers["content-type"] || "").split(";")[0].trim().toLowerCase();
      if (res.statusCode !== 200 || !/^image\/(x-icon|vnd\.microsoft\.icon|png|jpeg|gif|webp)$/.test(type) || Number(res.headers["content-length"] || 0) > MAX_BYTES) { res.resume(); return resolve(null); }
      const chunks = []; let size = 0;
      res.on("data", (c) => { size += c.length; if (size > MAX_BYTES) { req.destroy(); resolve(null); } else chunks.push(c); });
      res.on("end", () => resolve({ type, body: Buffer.concat(chunks) }));
      res.on("error", () => resolve(null));
    });
    req.on("timeout", () => { req.destroy(); resolve(null); });
    req.on("error", () => resolve(null));
  });
}

export function faviconRoutes({ requireAuth, fetchIcon = fetchIconFromNetwork }) {
  const r = Router();
  const cache = new Map(); // host -> { icon|null, exp }
  const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: "draft-7", legacyHeaders: false });
  r.get("/favicon", requireAuth, limiter, async (req, res, next) => {
    try {
      const host = String(req.query.host || "").toLowerCase();
      if (!HOST_RE.test(host)) return res.status(400).json({ error: "โดเมนไม่ถูกต้อง" });
      let hit = cache.get(host);
      if (!hit || hit.exp < Date.now()) {
        hit = { icon: await fetchIcon(host), exp: Date.now() + 6 * 3600 * 1000 };
        if (cache.size > 500) cache.delete(cache.keys().next().value);
        cache.set(host, hit);
      }
      if (!hit.icon) return res.status(404).end();
      res.setHeader("Content-Type", hit.icon.type); res.setHeader("Cache-Control", "private, max-age=86400"); res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox");
      res.send(hit.icon.body);
    } catch (e) { next(e); }
  });
  return r;
}
