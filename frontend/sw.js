// Caches the app shell so MyVault opens instantly and installs as a PWA.
// It never caches /api: vault data is only ever fetched live, so nothing sensitive is stored by the worker.
const VERSION = "myvault-shell-v3";
const SHELL = [
  "/", "/index.html", "/css/style.css", "/manifest.webmanifest", "/vendor/qrcode.js", "/vendor/hash-wasm.esm.js",
  "/js/app.js", "/js/api.js", "/js/account.js", "/js/audit.js", "/js/crypto.js", "/js/dialogs.js", "/js/generator.js", "/js/icons.js",
  "/js/importers.js", "/js/pages.js", "/js/store.js", "/js/totp.js", "/js/ui.js", "/js/vault.js", "/js/offline.js", "/js/webauthn.js",
  "/icons/icon.svg", "/icons/icon-192.png", "/icons/icon-512.png"
];

self.addEventListener("install", (e) => { e.waitUntil(caches.open(VERSION).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin || url.pathname.startsWith("/api/")) return;
  if (req.mode === "navigate") {
    e.respondWith(fetch(req).catch(() => caches.match("/index.html")));
    return;
  }
  // stale-while-revalidate for static assets
  e.respondWith(caches.match(req).then(hit => {
    const net = fetch(req).then(res => { if (res.ok) caches.open(VERSION).then(c => c.put(req, res.clone())); return res; }).catch(() => hit);
    return hit || net;
  }));
});
