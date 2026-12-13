// Decides whether a saved item may be filled into the current tab. Exact host or a subdomain of it; https only.
const clean = (h) => h.toLowerCase().replace(/^www\./, "");
const LOCAL = new Set(["localhost", "127.0.0.1"]);

export function canFill(tabUrl) {
  try { const u = new URL(tabUrl); return u.protocol === "https:" || (u.protocol === "http:" && LOCAL.has(u.hostname)); } catch { return false; }
}
export function hostMatches(itemUrl, tabUrl) {
  if (!itemUrl || !canFill(tabUrl)) return false;
  try {
    const it = new URL(/^[a-z]+:\/\//i.test(itemUrl) ? itemUrl : `https://${itemUrl}`);
    const a = clean(it.hostname), b = clean(new URL(tabUrl).hostname);
    if (!LOCAL.has(a) && !/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(a)) return false; // single-label hosts never match broadly
    return b === a || b.endsWith(`.${a}`);
  } catch { return false; }
}
