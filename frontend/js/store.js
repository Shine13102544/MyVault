// Shared application state and the operations that change it.
import { api } from "./api.js";
import { encryptPayload, decryptPayload, isUnlocked } from "./crypto.js";
import { toast, prefs } from "./ui.js";
import { saveSnapshot, clearSnapshot } from "./offline.js";
import { setReadOnly } from "./api.js";
import { hostOf } from "./importers.js";

export const state = {
  offline: false, envelope: null,
  user: null, platforms: [], items: [], corrupt: 0,
  filters: { q: "", platform: "", type: "", tag: "", fav: false },
  revealed: new Map(), // "id:field" -> timeout handle
  breached: new Set(), breachDone: false
};

// ---------- settings (local to this browser) ----------
const DEFAULTS = { theme: "system", autoLockMin: 5, clipboardSec: 30, view: "cards", favicons: false, offlineCache: true };
export const settings = (() => {
  let s = { ...DEFAULTS };
  try { s = { ...DEFAULTS, ...JSON.parse(localStorage.getItem("myvault-settings") || "{}") }; } catch { /* storage unavailable */ }
  return s;
})();
export function setSetting(key, value) {
  settings[key] = value;
  try { localStorage.setItem("myvault-settings", JSON.stringify(settings)); } catch { /* ignore */ }
  bus.emit(`setting:${key}`, value);
}

prefs.favicons = !!settings.favicons;
export const bus = new EventTarget();
bus.emit = (name, detail) => bus.dispatchEvent(new CustomEvent(name, { detail }));
bus.on = (name, fn) => bus.addEventListener(name, (e) => fn(e.detail));
export const rerender = () => { bus.emit("render"); scheduleSnapshot(); };
export const go = (path) => { if (location.hash === `#${path}`) bus.emit("route"); else location.hash = path; };

// ---------- items ----------
export const TYPES = { login: "บัญชี", note: "โน้ตลับ", card: "บัตร" };
const TRASH_DAYS = 30;

export function normalize(d = {}) {
  return {
    type: d.type || "login", title: d.title || "", username: d.username || "", password: d.password || "", url: d.url || "",
    notes: d.notes || "", tags: Array.isArray(d.tags) ? d.tags : [], favorite: !!d.favorite, totp: d.totp || "",
    card: { holder: "", number: "", expiry: "", cvv: "", ...(d.card || {}) },
    history: Array.isArray(d.history) ? d.history.slice(0, 10) : [],
    files: Array.isArray(d.files) ? d.files.slice(0, 8) : [],
    passwordChangedAt: d.passwordChangedAt || null, deletedAt: d.deletedAt || null
  };
}

export const platformName = (id) => state.platforms.find(p => p.id === id)?.name || "";
export const findItem = (id) => state.items.find(i => i.id === id);
export const liveItems = () => state.items.filter(i => !i.data.deletedAt);
export const trashItems = () => state.items.filter(i => i.data.deletedAt);
export const allTags = () => [...new Set(liveItems().flatMap(i => i.data.tags))].sort((a, b) => a.localeCompare(b, "th"));

let snapTimer;
function buildSnapshot() {
  return {
    user: { email: state.user?.email, totpEnabled: !!state.user?.totpEnabled, hasRecovery: !!state.user?.hasRecovery, lastBackupAt: state.user?.lastBackupAt || null, backupCodesLeft: 0, passkeyCount: state.user?.passkeyCount || 0 },
    envelope: state.envelope, platforms: state.platforms,
    items: state.items.filter(i => !i.broken).map(i => ({ id: i.id, platform_id: i.platform_id, encrypted_payload: i.encrypted_payload, payload_iv: i.payload_iv, enc_version: i.enc_version || 2, created_at: i.created_at, updated_at: i.updated_at }))
  };
}
export function scheduleSnapshot(now = false) {
  clearTimeout(snapTimer);
  if (state.offline || !state.envelope || !settings.offlineCache || !isUnlocked()) return;
  snapTimer = setTimeout(() => saveSnapshot(buildSnapshot()), now ? 0 : 1500);
}
bus.on("setting:offlineCache", (on) => { if (on) scheduleSnapshot(true); else clearSnapshot(); });
bus.on("setting:favicons", (on) => { prefs.favicons = !!on; rerender(); });

export const hostFor = (item) => hostOf(item.data.url) || hostOf(state.platforms.find(p => p.id === item.platform_id)?.website_url || "");

/** snapshot: pass the offline copy to load without the network (read-only mode). */
export async function loadVault(snapshot) {
  let platforms, rows;
  if (snapshot) { platforms = snapshot.platforms; rows = snapshot.items; state.offline = true; setReadOnly(true); }
  else {
    const [p, i, e] = await Promise.all([api.platforms(), api.items(), api.envelope().catch(() => null)]);
    platforms = p.platforms; rows = i.items; state.envelope = e?.envelope || null; state.offline = false; setReadOnly(false);
  }
  state.platforms = platforms;
  state.corrupt = 0;
  state.items = await Promise.all(rows.map(async (row) => {
    try { return { ...row, data: normalize(await decryptPayload(row)) }; }
    catch { state.corrupt++; return { ...row, data: normalize({ title: "ถอดรหัสไม่ได้", notes: "รายการนี้ถูกแก้ไขหรือเสียหาย" }), broken: true }; }
  }));
  if (snapshot) return;
  await upgradeLegacy();
  await purgeOldTrash();
  scheduleSnapshot(true);
}

/** Items saved by the first version had no associated data; re-encrypt them as v2 in the background. */
async function upgradeLegacy() {
  const legacy = state.items.filter(i => !i.broken && Number(i.enc_version || 1) < 2);
  if (!legacy.length) return;
  try {
    for (let n = 0; n < legacy.length; n += 100) {
      const chunk = legacy.slice(n, n + 100);
      const rows = await Promise.all(chunk.map(async i => ({ id: i.id, platformId: i.platform_id, ...(await encryptPayload(i.data, i.id)) })));
      await api.saveItems(rows);
      chunk.forEach((i, k) => Object.assign(i, { encrypted_payload: rows[k].encryptedPayload, payload_iv: rows[k].iv, enc_version: 2 }));
    }
  } catch { /* retried on next unlock */ }
}

async function purgeOldTrash() {
  const cutoff = Date.now() - TRASH_DAYS * 86400000;
  const stale = trashItems().filter(i => new Date(i.data.deletedAt).getTime() < cutoff);
  for (const i of stale) { try { await api.deleteItem(i.id); state.items = state.items.filter(x => x.id !== i.id); } catch { /* ignore */ } }
}

export async function persistItem(item) {
  if (!isUnlocked()) throw new Error("Vault ถูกล็อกอยู่");
  const enc = await encryptPayload(item.data, item.id);
  await api.saveItem({ id: item.id, platformId: item.platform_id || null, ...enc });
  Object.assign(item, { encrypted_payload: enc.encryptedPayload, payload_iv: enc.iv, enc_version: 2, updated_at: new Date().toISOString() });
  if (!state.items.includes(item)) state.items.unshift(item);
  return item;
}

export function newItem(data, platformId) {
  const now = new Date().toISOString();
  return { id: crypto.randomUUID(), platform_id: platformId || null, created_at: now, updated_at: now, data: normalize(data) };
}

export async function updateItem(item, patch, platformId) {
  const before = structuredClone(item.data), beforePlatform = item.platform_id;
  item.data = normalize({ ...item.data, ...patch });
  if (platformId !== undefined) item.platform_id = platformId || null;
  try { await persistItem(item); }
  catch (e) { item.data = before; item.platform_id = beforePlatform; throw e; }
  return item;
}

export const toggleFavorite = (item) => updateItem(item, { favorite: !item.data.favorite });

export async function moveToTrash(item) {
  await updateItem(item, { deletedAt: new Date().toISOString() });
  rerender();
  toast("ย้ายไปถังขยะแล้ว เก็บไว้ 30 วัน", { action: { label: "เลิกทำ", run: () => restoreItem(item).catch(e => toast(e.message, { kind: "error" })) } });
}
export async function restoreItem(item) { await updateItem(item, { deletedAt: null }); rerender(); toast("กู้คืนแล้ว", { kind: "success" }); }
export async function deleteForever(item) { await api.deleteItem(item.id); state.items = state.items.filter(i => i.id !== item.id); rerender(); }

export function applyFilters(list) {
  const { q, platform, type, tag, fav } = state.filters;
  const query = q.trim().toLowerCase();
  return list.filter(i => (!platform || i.platform_id === platform) && (!type || i.data.type === type) && (!tag || i.data.tags.includes(tag)) && (!fav || i.data.favorite) &&
    (!query || `${i.data.title} ${i.data.username} ${platformName(i.platform_id)} ${i.data.tags.join(" ")} ${i.data.url}`.toLowerCase().includes(query)))
    .sort((a, b) => Number(b.data.favorite) - Number(a.data.favorite) || new Date(b.updated_at) - new Date(a.updated_at));
}

// ---------- clipboard ----------
let clipTimer;
export async function copyText(text, { label = "คัดลอกแล้ว", secret = false } = {}) {
  try {
    await navigator.clipboard.writeText(text);
    const sec = settings.clipboardSec;
    toast(secret && sec ? `${label} จะล้างคลิปบอร์ดใน ${sec} วินาที` : label, { kind: "success" });
    clearTimeout(clipTimer);
    if (secret && sec) clipTimer = setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), sec * 1000);
  } catch { toast("คัดลอกไม่ได้ ต้องเปิดผ่าน HTTPS และอนุญาตคลิปบอร์ด", { kind: "error" }); }
}

// ---------- reveal state ----------
export function reveal(key, ms = 15000) {
  clearTimeout(state.revealed.get(key));
  state.revealed.set(key, setTimeout(() => { state.revealed.delete(key); rerender(); }, ms));
}
export function hideAllSecrets() {
  if (!state.revealed.size) return;
  state.revealed.forEach(t => clearTimeout(t)); state.revealed.clear(); rerender();
}

export function wipeSession() {
  state.offline = false; state.envelope = null; setReadOnly(false);
  state.user = null; state.platforms = []; state.items = []; state.corrupt = 0; state.breached = new Set(); state.breachDone = false;
  state.revealed.forEach(t => clearTimeout(t)); state.revealed.clear();
  state.filters = { q: "", platform: "", type: "", tag: "", fav: false };
}

import { analyze, scoreOf } from "./audit.js";
export const analysis = () => analyze(state.items, { totpEnabled: !!state.user?.totpEnabled, hasRecovery: !!state.user?.hasRecovery, lastBackupAt: state.user?.lastBackupAt });
export const securityScore = (a = analysis()) => scoreOf(a, state.breached);
