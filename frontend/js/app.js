import { api, setUnauthorizedHandler } from "./api.js";
import { unlockVault, lockVault, isUnlocked } from "./crypto.js";
import { icon } from "./icons.js";
import { $, h, clear, toast, capsHint } from "./ui.js";
import { state, settings, setSetting, loadVault, wipeSession, bus, go, rerender, hideAllSecrets } from "./store.js";
import { renderVault, stopVaultTimers } from "./vault.js";
import { renderPlatforms, renderSecurity, renderGenerator, renderSettings } from "./pages.js";
import { itemDialog, openPalette, openHelp } from "./dialogs.js";
import { forgotMaster, unlockWithPasskey } from "./account.js";
import { loadSnapshot, clearSnapshot } from "./offline.js";
import { webauthnSupported, getPasskey } from "./webauthn.js";

const views = { auth: $("authView"), unlock: $("unlockView"), app: $("appView") };
const content = $("content");
function show(name) { Object.entries(views).forEach(([k, el]) => el.classList.toggle("hidden", k !== name)); }

// ---------- theme ----------
function applyTheme() {
  if (settings.theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = settings.theme;
  const dark = document.documentElement.dataset.theme === "dark" || (settings.theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  $("themeBtn")?.replaceChildren(icon(dark ? "sun" : "moon", 18));
}
const toggleTheme = () => {
  const dark = document.documentElement.dataset.theme === "dark" || (settings.theme === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  setSetting("theme", dark ? "light" : "dark");
};
bus.on("setting:theme", applyTheme);
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", applyTheme);

// ---------- auth steps ----------
function steps(active, withTwoFa) {
  const labels = withTwoFa ? ["เข้าสู่ระบบ", "ยืนยัน 2FA", "ปลดล็อก Vault"] : ["เข้าสู่ระบบ", "ปลดล็อก Vault"];
  for (const id of ["authSteps", "unlockSteps"]) {
    $(id).replaceChildren(...labels.map((l, i) => h("li", { class: i < active ? "done" : i === active ? "current" : "", "aria-current": i === active ? "step" : null },
      h("span", { class: "step-dot" }, i < active ? icon("check", 12) : String(i + 1)), h("span", { text: l }))));
  }
}
let usesTwoFa = false;
function showAuth(message) {
  show("auth"); steps(0, usesTwoFa);
  $("loginForm").classList.remove("hidden"); $("twoFaForm").classList.add("hidden");
  $("authError").textContent = message || ""; $("authError").classList.toggle("hidden", !message);
  $("loginPassword").value = ""; setTimeout(() => $("loginEmail").focus(), 30);
}
function showUnlock() {
  show("unlock"); steps(usesTwoFa ? 2 : 1, usesTwoFa);
  $("unlockUser").textContent = state.user.email; $("lockArt").classList.remove("open");
  $("unlockError").classList.add("hidden"); $("unlockPassword").value = ""; setTimeout(() => $("unlockPassword").focus(), 30);
  $("offlineNote").classList.toggle("hidden", !state.offline); $("forgotBtn").classList.toggle("hidden", state.offline);
  $("passkeyUnlockWrap").classList.add("hidden");
  if (!state.offline && webauthnSupported()) api.passkeyUnlockInfo().then(({ credentials }) => $("passkeyUnlockWrap").classList.toggle("hidden", !credentials.length)).catch(() => {});
}
const setBusy = (btn, busy, label, busyLabel) => { btn.disabled = busy; btn.replaceChildren(...(busy ? [h("span", { class: "spinner", "aria-hidden": "true" }), busyLabel] : [label])); };
const showErr = (el, msg) => { el.textContent = msg; el.classList.remove("hidden"); };

async function afterLogin() {
  state.user = (await api.me()).user; usesTwoFa = state.user.totpEnabled;
  showUnlock();
}

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("loginBtn"); $("authError").classList.add("hidden"); setBusy(btn, true, "เข้าสู่ระบบ", "กำลังตรวจสอบ…");
  try {
    const r = await api.login($("loginEmail").value.trim(), $("loginPassword").value);
    $("loginPassword").value = "";
    if (r.needs2fa) {
      usesTwoFa = true; steps(1, true); pendingChallenge = r.challenge;
      const canPasskey = !!r.methods?.passkey && webauthnSupported(), canTotp = !!r.methods?.totp;
      $("passkeyLoginBtn").classList.toggle("hidden", !canPasskey); $("twoFaTotp").classList.toggle("hidden", !canTotp);
      $("twoFaDivider").classList.toggle("hidden", !(canPasskey && canTotp)); $("twoFaCode").required = canTotp;
      if (!canTotp && !canPasskey) throw new Error("เบราว์เซอร์นี้ไม่รองรับ Passkey ที่ใช้ยืนยันบัญชีนี้");
      $("loginForm").classList.add("hidden"); $("twoFaForm").classList.remove("hidden"); $("twoFaCode").value = "";
      setTimeout(() => (canTotp ? $("twoFaCode") : $("passkeyLoginBtn")).focus(), 30);
    } else await afterLogin();
  } catch (err) { showErr($("authError"), err.message); }
  setBusy(btn, false, "เข้าสู่ระบบ");
});
let pendingChallenge = "";
$("twoFaForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("twoFaBtn"); $("authError").classList.add("hidden"); setBusy(btn, true, "ยืนยัน", "กำลังตรวจสอบ…");
  try { await api.login2fa(pendingChallenge, $("twoFaCode").value); await afterLogin(); }
  catch (err) { showErr($("authError"), err.message); if (err.status === 401 && /หมดเวลา/.test(err.message)) showAuth(err.message); }
  setBusy(btn, false, "ยืนยัน");
});
$("passkeyLoginBtn").addEventListener("click", async () => {
  $("authError").classList.add("hidden");
  try {
    const { options, token } = await api.passkeyLoginOptions(pendingChallenge);
    const { response } = await getPasskey(options);
    await api.passkeyLoginVerify({ challenge: pendingChallenge, token, response });
    await afterLogin();
  } catch (err) { showErr($("authError"), err.message); }
});
$("twoFaBack").addEventListener("click", () => showAuth());

// ---------- unlock ----------
let offlineSnapshot = null;
async function enterVault() {
  await loadVault(state.offline ? offlineSnapshot : undefined);
  views.app.classList.toggle("is-readonly", state.offline); $("readonlyBar").classList.toggle("hidden", !state.offline);
  show("app"); startAutoLock(); renderRoute();
  if (!location.hash || location.hash === "#/") go("/vault");
}
$("unlockForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("unlockBtn"); $("unlockError").classList.add("hidden"); setBusy(btn, true, "ปลดล็อก", "กำลังปลดล็อก…");
  try {
    const envelope = state.offline ? offlineSnapshot.envelope : (await api.envelope()).envelope;
    await unlockVault($("unlockPassword").value, envelope);
    $("unlockPassword").value = "";
    $("lockArt").classList.add("open");
    await new Promise(r => setTimeout(r, 320));
    await enterVault();
  } catch (err) { showErr($("unlockError"), err.message); lockVault(); }
  setBusy(btn, false, "ปลดล็อก");
});
$("passkeyUnlockBtn").addEventListener("click", async () => {
  $("unlockError").classList.add("hidden");
  try { await unlockWithPasskey(); $("lockArt").classList.add("open"); await new Promise(r => setTimeout(r, 320)); await enterVault(); }
  catch (err) { showErr($("unlockError"), err.message); lockVault(); }
});
$("forgotBtn").addEventListener("click", () => forgotMaster(async () => { show("app"); await enterVault(); }));
$("unlockLogout").addEventListener("click", () => doLogout());

// ---------- lock / logout ----------
let lockTimer = null, lastActivity = Date.now(), warned = false;
function lock(reason) {
  lockVault(); stopVaultTimers(); stopAutoLock();
  state.items = []; state.platforms = []; state.revealed.forEach(t => clearTimeout(t)); state.revealed.clear();
  document.querySelectorAll("dialog").forEach(d => d.close()); document.querySelectorAll(".popover").forEach(p => p.remove());
  clear(content);
  if (state.user) { showUnlock(); if (reason) showErr($("unlockError"), reason); } else showAuth(reason);
}
async function doLogout(message) {
  try { await api.logout(); } catch { /* already gone */ }
  await clearSnapshot(); offlineSnapshot = null;
  lockVault(); stopAutoLock(); wipeSession(); usesTwoFa = false; clear(content);
  document.querySelectorAll("dialog").forEach(d => d.close());
  showAuth(message);
}
bus.on("lock", () => lock());
bus.on("loggedout", () => { clearSnapshot(); lockVault(); stopAutoLock(); wipeSession(); clear(content); showAuth(); });
bus.on("user", () => rerender());
bus.on("help", openHelp);
setUnauthorizedHandler(() => { if (!views.app.classList.contains("hidden") || !views.unlock.classList.contains("hidden")) { lockVault(); stopAutoLock(); wipeSession(); clear(content); showAuth("Session หมดอายุ กรุณาเข้าสู่ระบบใหม่"); } });
$("lockBtn").addEventListener("click", () => lock());
$("logoutBtn").addEventListener("click", () => doLogout());
$("themeBtn").addEventListener("click", toggleTheme);
$("paletteBtn").addEventListener("click", () => openPalette(paletteActions));

// ---------- auto-lock ----------
const bump = () => { lastActivity = Date.now(); warned = false; };
["pointerdown", "keydown", "touchstart", "scroll", "mousemove"].forEach(ev => window.addEventListener(ev, bump, { passive: true, capture: true }));
function startAutoLock() {
  stopAutoLock(); bump();
  lockTimer = setInterval(() => {
    if (!isUnlocked()) return;
    const left = Math.ceil((lastActivity + settings.autoLockMin * 60000 - Date.now()) / 1000);
    const m = Math.floor(Math.max(0, left) / 60), s = String(Math.max(0, left) % 60).padStart(2, "0");
    $("lockTimerText").textContent = `${m}:${s}`;
    $("lockTimer").classList.toggle("warn", left <= 30);
    if (left <= 30 && left > 0 && !warned) { warned = true; toast(`จะล็อก Vault ใน ${left} วินาที`, { kind: "info", timeout: 8000, action: { label: "อยู่ต่อ", run: bump } }); }
    if (left <= 0) lock("ล็อกอัตโนมัติเพราะไม่มีการใช้งาน");
  }, 1000);
}
function stopAutoLock() { clearInterval(lockTimer); lockTimer = null; }
document.addEventListener("visibilitychange", () => { if (document.hidden) hideAllSecrets(); });

// ---------- routing ----------
function parseRoute() {
  const [, name = "vault", id = ""] = (location.hash.replace(/^#/, "") || "/vault").split("/");
  return { name: ["vault", "trash", "platforms", "security", "generator", "settings"].includes(name) ? name : "vault", id: decodeURIComponent(id) };
}
function renderRoute() {
  if (!isUnlocked() || views.app.classList.contains("hidden")) return;
  const r = parseRoute();
  stopVaultTimers();
  document.querySelectorAll("[data-route]").forEach(b => { const on = b.dataset.route === r.name; b.classList.toggle("active", on); if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current"); });
  const fn = { vault: renderVault, trash: renderVault, platforms: renderPlatforms, security: renderSecurity, generator: renderGenerator, settings: renderSettings }[r.name];
  const active = document.activeElement, hadSearch = active?.id === "vaultSearch", pos = active?.selectionStart;
  fn(content, r);
  if (hadSearch) { const s = $("vaultSearch"); s.focus(); s.setSelectionRange(pos, pos); }
  document.title = `${{ vault: "คลังรหัสผ่าน", trash: "ถังขยะ", platforms: "แพลตฟอร์ม", security: "ความปลอดภัย", generator: "ตัวสร้างรหัสผ่าน", settings: "ตั้งค่า" }[r.name]} - MyVault`;
}
window.addEventListener("hashchange", () => { renderRoute(); if (!parseRoute().id) content.scrollTop = 0; });
bus.on("route", renderRoute);
bus.on("render", renderRoute);
document.querySelectorAll("[data-route]").forEach(b => b.addEventListener("click", () => { if (b.dataset.route === "vault" || b.dataset.route === "trash") state.filters = { q: "", platform: "", type: "", tag: "", fav: false }; go(`/${b.dataset.route}`); }));

// ---------- shortcuts ----------
const paletteActions = { newItem: () => itemDialog(null), toggleTheme };
document.addEventListener("keydown", (e) => {
  if (!isUnlocked()) return;
  const mod = e.ctrlKey || e.metaKey;
  if (mod && e.key.toLowerCase() === "k") { e.preventDefault(); if (!document.querySelector("dialog[open]")) openPalette(paletteActions); return; }
  if (mod && e.shiftKey && e.key.toLowerCase() === "l") { e.preventDefault(); lock(); return; }
  if (document.querySelector("dialog[open]") || mod || e.altKey) return;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName) || document.activeElement?.isContentEditable;
  if (typing) return;
  if (e.key === "/") { const s = $("vaultSearch"); if (s) { e.preventDefault(); s.focus(); } }
  else if (e.key === "n") { e.preventDefault(); itemDialog(null); }
  else if (e.key === "?") { e.preventDefault(); openHelp(); }
});

// ---------- boot ----------
function hydrateIcons() { document.querySelectorAll("[data-icon]").forEach(el => el.replaceChildren(icon(el.dataset.icon, Number(el.dataset.size) || 20))); }
function setupOffline() {
  const bar = $("offlineBar"); const upd = () => bar.classList.toggle("hidden", navigator.onLine);
  addEventListener("online", upd); addEventListener("offline", upd); upd();
}
document.querySelectorAll('input[type="password"]').forEach((i) => i.after(capsHint(i)));

async function boot() {
  applyTheme(); hydrateIcons(); setupOffline();
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
  try { state.user = (await api.me()).user; usesTwoFa = state.user.totpEnabled; showUnlock(); }
  catch (err) {
    const snap = err.offline ? await loadSnapshot() : null;
    if (snap) { offlineSnapshot = snap; state.offline = true; state.user = { ...snap.user }; showUnlock(); }
    else showAuth();
  }
  addEventListener("online", () => { if (state.offline) toast("กลับมาออนไลน์แล้ว โหลดหน้าใหม่เพื่อแก้ไขข้อมูล", { kind: "info", timeout: 9000, action: { label: "โหลดใหม่", run: () => location.reload() } }); });
}
boot();
