// Single source of truth for the Content-Security-Policy: used by Express (helmet) and mirrored in vercel.json
// (static files on Vercel bypass Express). A test fails if the two ever drift apart.
export function cspDirectives({ isProd }) {
  const d = {
    "default-src": ["'self'"],
    "script-src": ["'self'", "'wasm-unsafe-eval'"],
    "script-src-attr": ["'none'"],
    "style-src": ["'self'"],
    "img-src": ["'self'", "data:"],
    "font-src": ["'self'"],
    // api.pwnedpasswords.com is only contacted by the optional breach check, using k-anonymity (5 hash characters).
    "connect-src": ["'self'", "https://api.pwnedpasswords.com"],
    "manifest-src": ["'self'"],
    "worker-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'self'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"]
  };
  if (isProd) d["upgrade-insecure-requests"] = [];
  return d;
}
export const cspString = (opts) => Object.entries(cspDirectives(opts)).map(([k, v]) => [k, ...v].join(" ")).join("; ");
