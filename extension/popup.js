import { unlockVault, lockVault, decryptPayload, isUnlocked } from "./js/crypto.js";
import { totpNow } from "./js/totp.js";
import { hostMatches, canFill } from "./js/match.js";
import { fillForm } from "./js/fill.js";

const $ = (id) => document.getElementById(id);
const show = (...ids) => ["setup", "unlock", "main"].forEach(id => $(id).classList.toggle("hidden", !ids.includes(id)));
const say = (text) => { $("msg").textContent = text || ""; $("msg").classList.toggle("hidden", !text); };
let cfg = null, items = [], tab = null;

async function api(path) {
  let res;
  try { res = await fetch(cfg.server + path, { headers: { Authorization: `Bearer ${cfg.token}` }, credentials: "omit", cache: "no-store" }); }
  catch { throw new Error("เชื่อมต่อเซิร์ฟเวอร์ไม่ได้"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(res.status === 401 ? "โทเค็นถูกเพิกถอนหรือไม่ถูกต้อง" : data.error || "เกิดข้อผิดพลาด");
  return data;
}
const origin = (url) => { const u = new URL(url); if (u.protocol !== "https:" && !(u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname))) throw new Error("ต้องเป็น https:// (หรือ http://localhost)"); return u.origin; };

async function init() {
  cfg = (await chrome.storage.local.get(["server", "token"]));
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!cfg.server || !cfg.token) { $("status").textContent = "ยังไม่ได้เชื่อมต่อ"; return show("setup"); }
  $("status").textContent = new URL(cfg.server).host; show("unlock"); $("master").focus();
}

$("saveSetup").addEventListener("click", async () => {
  try {
    say("");
    const server = origin($("server").value.trim()), token = $("token").value.trim();
    if (!/^mvx_[\w-]{20,}$/.test(token)) throw new Error("รูปแบบโทเค็นไม่ถูกต้อง");
    if (!await chrome.permissions.request({ origins: [`${server}/*`] })) throw new Error("ต้องอนุญาตให้ส่วนขยายเชื่อมต่อเซิร์ฟเวอร์นี้");
    cfg = { server, token }; await api("/api/auth/me");
    await chrome.storage.local.set(cfg); $("token").value = ""; await init();
  } catch (e) { say(e.message); }
});
$("disconnect").addEventListener("click", async () => { await chrome.storage.local.remove(["server", "token"]); cfg = {}; lockVault(); items = []; await init(); });

$("unlockBtn").addEventListener("click", async () => {
  const btn = $("unlockBtn"); say(""); btn.disabled = true; btn.textContent = "กำลังปลดล็อก…";
  try {
    const [{ envelope }, { items: rows }, { platforms }] = await Promise.all([api("/api/vault/key-envelope"), api("/api/vault/items"), api("/api/platforms")]);
    await unlockVault($("master").value, envelope); $("master").value = "";
    const site = Object.fromEntries(platforms.map(p => [p.id, p.website_url]));
    items = [];
    for (const row of rows) { try { const d = await decryptPayload(row); if (!d.deletedAt && (d.type || "login") === "login") items.push({ id: row.id, d, url: d.url || site[row.platform_id] || "" }); } catch { /* skip */ } }
    render(); show("main"); $("lockBtn").classList.remove("hidden"); $("search").focus();
  } catch (e) { say(e.message); lockVault(); }
  btn.disabled = false; btn.textContent = "ปลดล็อก";
});
$("master").addEventListener("keydown", (e) => { if (e.key === "Enter") $("unlockBtn").click(); });
$("lockBtn").addEventListener("click", () => { lockVault(); items = []; $("lockBtn").classList.add("hidden"); $("list").replaceChildren(); show("unlock"); $("master").focus(); });
$("search").addEventListener("input", render);

const btn = (label, cls, fn, disabled) => { const b = document.createElement("button"); b.type = "button"; b.textContent = label; if (cls) b.className = cls; b.disabled = !!disabled; b.addEventListener("click", fn); return b; };
async function copy(text, label) { await navigator.clipboard.writeText(text); say(""); $("siteHint").textContent = `${label} (ล้างคลิปบอร์ดใน 30 วินาที)`; setTimeout(() => navigator.clipboard.writeText("").catch(() => {}), 30000); }

async function fill(it) {
  try {
    const [r] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: fillForm, args: [it.d.username, it.d.password] });
    const f = r?.result || {};
    if (f.user || f.password) window.close(); else say("ไม่พบช่องกรอกรหัสผ่านบนหน้านี้");
  } catch { say("กรอกอัตโนมัติไม่ได้บนหน้านี้"); }
}

function render() {
  if (!isUnlocked()) return;
  const q = $("search").value.trim().toLowerCase();
  const fillable = tab?.url && canFill(tab.url);
  const host = fillable ? new URL(tab.url).hostname : "";
  $("siteHint").textContent = fillable ? `หน้านี้: ${host}` : "หน้านี้กรอกอัตโนมัติไม่ได้ (ต้องเป็น https)";
  const scored = items.map(i => ({ ...i, match: fillable && hostMatches(i.url, tab.url) }))
    .filter(i => (!q && i.match) || (q && `${i.d.title} ${i.d.username} ${i.url}`.toLowerCase().includes(q)))
    .sort((a, b) => Number(b.match) - Number(a.match) || a.d.title.localeCompare(b.d.title, "th")).slice(0, 30);
  const ul = $("list"); ul.replaceChildren();
  if (!scored.length) { const li = document.createElement("li"); li.className = "muted"; li.textContent = q ? "ไม่พบรายการ" : "ไม่มีรายการที่ตรงกับเว็บนี้ พิมพ์ค้นหาเพื่อดูทั้งหมด"; ul.append(li); return; }
  for (const it of scored) {
    const li = document.createElement("li"); if (it.match) li.className = "match";
    const head = document.createElement("div"); head.className = "row";
    const t = document.createElement("div"); t.className = "grow";
    const title = document.createElement("div"); title.className = "title"; title.textContent = it.d.title;
    const sub = document.createElement("div"); sub.className = "muted"; sub.textContent = it.d.username || "";
    t.append(title, sub); head.append(t);
    const actions = document.createElement("div"); actions.className = "actions";
    actions.append(btn("กรอก", "fill", () => fill(it), !it.match),
      btn("ชื่อผู้ใช้", "", () => copy(it.d.username, "คัดลอกชื่อผู้ใช้แล้ว"), !it.d.username),
      btn("รหัสผ่าน", "", () => copy(it.d.password, "คัดลอกรหัสผ่านแล้ว"), !it.d.password));
    if (it.d.totp) actions.append(btn("2FA", "", async () => { const r = await totpNow(it.d.totp); await copy(r.code, `คัดลอกรหัส 2FA ${r.code} แล้ว`); }));
    li.append(head, actions); ul.append(li);
  }
}
init().catch(e => say(e.message));
