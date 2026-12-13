// Vault health checks. All analysis runs locally on decrypted data.
import { strength } from "./generator.js";

const DAY = 86400000;
export const OLD_AFTER_DAYS = 365;

export function analyze(items, { totpEnabled, hasRecovery, lastBackupAt }) {
  const live = items.filter(i => !i.data.deletedAt && i.data.type === "login" && i.data.password);
  const byPw = new Map();
  for (const i of live) byPw.set(i.data.password, [...(byPw.get(i.data.password) || []), i.id]);
  const reused = new Set([...byPw.values()].filter(ids => ids.length > 1).flat());
  const weak = new Set(), old = new Set();
  const now = Date.now();
  for (const i of live) {
    if (strength(i.data.password).score <= 1) weak.add(i.id);
    const changed = new Date(i.data.passwordChangedAt || i.updated_at || i.created_at).getTime();
    if (Number.isFinite(changed) && now - changed > OLD_AFTER_DAYS * DAY) old.add(i.id);
  }
  const account = [];
  if (!totpEnabled) account.push({ id: "no2fa", weight: 10, title: "ยังไม่ได้เปิดการยืนยันตัวตนสองชั้น", page: "security" });
  if (!hasRecovery) account.push({ id: "norecovery", weight: 12, title: "ยังไม่มี Recovery Key", page: "security" });
  const backupAge = lastBackupAt ? (now - new Date(lastBackupAt).getTime()) / DAY : Infinity;
  if (backupAge > 30) account.push({ id: "nobackup", weight: 5, title: lastBackupAt ? "สำรองข้อมูลครั้งล่าสุดนานกว่า 30 วัน" : "ยังไม่เคยสำรองข้อมูล", page: "settings" });
  return { reused, weak, old, account, liveCount: live.length };
}

export function scoreOf(a, breached = new Set()) {
  const penalty = a.reused.size * 6 + a.weak.size * 8 + a.old.size * 2 + breached.size * 14 + a.account.reduce((s, x) => s + x.weight, 0);
  return Math.max(0, Math.min(100, 100 - penalty));
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));
async function sha1Hex(text) {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

/** Have I Been Pwned range API: only the first 5 hex chars of the SHA-1 leave the browser (k-anonymity). */
export async function breachCount(password, fetchImpl = fetch) {
  const hash = await sha1Hex(password);
  const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`, { headers: { "Add-Padding": "true" }, referrerPolicy: "no-referrer" });
  if (!res.ok) throw new Error("ตรวจสอบไม่สำเร็จ");
  const suffix = hash.slice(5);
  for (const line of (await res.text()).split("\n")) {
    const [s, n] = line.trim().split(":");
    if (s === suffix) return Number(n) || 0;
  }
  return 0;
}

export async function scanBreaches(items, onProgress, shouldStop = () => false) {
  const live = items.filter(i => !i.data.deletedAt && i.data.type === "login" && i.data.password);
  const cache = new Map(), hit = new Set();
  let done = 0;
  for (const i of live) {
    if (shouldStop()) break;
    if (!cache.has(i.data.password)) { cache.set(i.data.password, await breachCount(i.data.password)); await sleep(120); }
    if (cache.get(i.data.password) > 0) hit.add(i.id);
    onProgress?.(++done, live.length);
  }
  return hit;
}
