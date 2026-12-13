// Platforms, security centre, generator and settings pages.
import { h, clear, iconButton, mark, confirmDialog, toast, relTime, fmtDate } from "./ui.js";
import { icon } from "./icons.js";
import { api } from "./api.js";
import { state, settings, setSetting, liveItems, analysis, securityScore, go, rerender, bus } from "./store.js";
import { scanBreaches } from "./audit.js";
import { hostOf } from "./importers.js";
import { generatorPanel, platformDialog } from "./dialogs.js";
import { createRecoveryKey, changeMaster, changeLoginPassword, setup2fa, disable2fa, regenerateBackupCodes, exportBackup, restoreBackup, importFromOtherManager, addPasskey, enablePasskeyUnlock, removePasskey, createExtensionToken, revokeExtensionToken } from "./account.js";
import { clearSnapshot } from "./offline.js";

const err = (e) => toast(e.message || "เกิดข้อผิดพลาด", { kind: "error" });
const head = (title, ...actions) => h("header", { class: "page-head" }, h("h1", { text: title }), h("div", { class: "row-gap" }, actions));
const card = (title, desc, ...kids) => h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: title }), desc && h("p", { class: "muted", text: desc })), ...kids);
const pill = (on, yes, no) => h("span", { class: `pill ${on ? "pill-good" : "pill-warn"}`, text: on ? yes : no });
const setting = (label, desc, control) => h("div", { class: "setting" }, h("div", {}, h("div", { class: "setting-label", text: label }), desc && h("p", { class: "muted", text: desc })), control);

// ---------- platforms ----------
export function renderPlatforms(root) {
  const counts = new Map();
  liveItems().forEach(i => counts.set(i.platform_id, (counts.get(i.platform_id) || 0) + 1));
  const del = async (p) => {
    const n = counts.get(p.id) || 0;
    if (!await confirmDialog({ title: `ลบ "${p.name}"?`, message: n ? `มี ${n} รายการในแพลตฟอร์มนี้ รายการจะยังอยู่ แต่จะกลายเป็น "ไม่ระบุแพลตฟอร์ม"` : "ลบแพลตฟอร์มนี้?", confirmLabel: "ลบแพลตฟอร์ม", danger: true })) return;
    try { await api.deletePlatform(p.id); state.items.forEach(i => { if (i.platform_id === p.id) i.platform_id = null; }); state.platforms = (await api.platforms()).platforms; rerender(); toast("ลบแพลตฟอร์มแล้ว"); } catch (e) { err(e); }
  };
  const body = state.platforms.length ? h("div", { class: "grid-cards" }, state.platforms.map(p => h("article", { class: "card platform-card" },
    h("button", { class: "platform-main", type: "button", onclick: () => { state.filters = { q: "", platform: p.id, type: "", tag: "", fav: false }; go("/vault"); } }, mark(p.name, "lg", hostOf(p.website_url || "")),
      h("span", { class: "item-text" }, h("span", { class: "item-title", text: p.name }), h("span", { class: "item-sub", text: `${counts.get(p.id) || 0} บัญชี` }))),
    h("div", { class: "platform-foot" }, p.website_url ? h("a", { href: p.website_url, target: "_blank", rel: "noopener noreferrer", class: "muted trunc", text: p.website_url.replace(/^https?:\/\//, "") }) : h("span", { class: "muted", text: "ไม่มีเว็บไซต์" }),
      h("div", { class: "row-gap" }, iconButton("pencil", "แก้ไข", () => platformDialog(p)), iconButton("trash", "ลบ", () => del(p), "danger-hover")))))
  ) : h("div", { class: "empty" }, h("div", { class: "empty-art" }, icon("folder", 30)), h("h3", { text: "ยังไม่มีแพลตฟอร์ม" }), h("p", { class: "muted", text: "จัดกลุ่มบัญชีตามบริการ เช่น Google, ธนาคาร หรือ GitHub" }),
    h("button", { class: "btn btn-primary needs-online", type: "button", onclick: () => platformDialog() }, icon("plus", 16), "เพิ่มแพลตฟอร์ม"));
  clear(root).append(h("section", { class: "page" }, head("แพลตฟอร์ม", h("button", { class: "btn btn-primary needs-online", type: "button", onclick: () => platformDialog() }, icon("plus", 16), "เพิ่มแพลตฟอร์ม")), body));
}

// ---------- security ----------
const ACTIVITY = {
  login_ok: "เข้าสู่ระบบ", login_fail: "เข้าสู่ระบบไม่สำเร็จ", login_2fa_fail: "รหัส 2FA ไม่ถูกต้อง", logout: "ออกจากระบบ", logout_all: "ออกจากระบบทุกอุปกรณ์",
  master_password_changed: "เปลี่ยน Master Password", login_password_changed: "เปลี่ยนรหัสผ่านเข้าสู่ระบบ", recovery_key_created: "สร้าง Recovery Key",
  "2fa_enabled": "เปิดใช้ 2FA", "2fa_disabled": "ปิด 2FA", backup_codes_regenerated: "สร้างรหัสสำรอง 2FA ใหม่", backup_code_used: "ใช้รหัสสำรอง 2FA",
  passkey_added: "เพิ่ม Passkey", passkey_removed: "ลบ Passkey", passkey_unlock_enabled: "เปิดปลดล็อกด้วย Passkey", extension_token_created: "สร้างโทเค็นส่วนขยาย", extension_token_revoked: "เพิกถอนโทเค็นส่วนขยาย",
  backup_exported: "สำรองข้อมูล", platform_created: "เพิ่มแพลตฟอร์ม", platform_deleted: "ลบแพลตฟอร์ม", platforms_imported: "นำเข้าแพลตฟอร์ม", items_bulk_saved: "บันทึกรายการจำนวนมาก", item_deleted: "ลบรายการถาวร"
};
const BAD = new Set(["login_fail", "login_2fa_fail"]);
let scanning = false, stopScan = false;

function issueSection(title, desc, ids, kind) {
  const items = ids.map(id => state.items.find(i => i.id === id)).filter(Boolean);
  if (!items.length) return null;
  return h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", {}, title, h("span", { class: `badge badge-${kind}`, text: String(items.length) })), h("p", { class: "muted", text: desc })),
    h("ul", { class: "issue-list" }, items.map(i => h("li", {}, h("button", { class: "issue-row", type: "button", onclick: () => go(`/vault/${i.id}`) }, mark(i.data.title, "sm"), h("span", { class: "item-text" }, h("span", { class: "item-title", text: i.data.title }), h("span", { class: "item-sub", text: i.data.username || "—" })), icon("chevron", 16))))));
}

export function renderSecurity(root) {
  const a = analysis(), score = securityScore(a);
  const run = async (btn) => {
    if (scanning) { stopScan = true; return; }
    if (!await confirmDialog({ title: "ตรวจสอบรหัสที่รั่วไหล", message: "ระบบจะส่งเฉพาะ 5 ตัวอักษรแรกของแฮช SHA-1 ของแต่ละรหัสไปที่ Have I Been Pwned (วิธี k-anonymity) รหัสจริงและชื่อบัญชีไม่ถูกส่งออกจากเบราว์เซอร์", confirmLabel: "เริ่มตรวจ" })) return;
    scanning = true; stopScan = false;
    try {
      state.breached = await scanBreaches(state.items, (d, t) => { btn.textContent = `กำลังตรวจ ${d}/${t} (กดเพื่อหยุด)`; }, () => stopScan);
      state.breachDone = !stopScan;
      toast(state.breached.size ? `พบรหัสที่เคยรั่วไหล ${state.breached.size} รายการ` : "ไม่พบรหัสที่รั่วไหล", { kind: state.breached.size ? "error" : "success" });
    } catch (e) { toast(e.offline ? e.message : "เชื่อมต่อบริการตรวจสอบไม่ได้ ลองใหม่ภายหลัง", { kind: "error" }); }
    scanning = false; rerender();
  };
  const scanBtn = h("button", { class: "btn btn-secondary", type: "button" }, icon("shield-alert", 16), state.breachDone ? "ตรวจรหัสรั่วอีกครั้ง" : "ตรวจรหัสที่รั่วไหล");
  scanBtn.addEventListener("click", () => run(scanBtn));

  const sessionsBox = h("div", { class: "stack-sm" }, h("p", { class: "muted", text: "กำลังโหลด…" }));
  const activityBox = h("div", { class: "stack-sm" }, h("p", { class: "muted", text: "กำลังโหลด…" }));
  api.sessions().then(({ sessions }) => sessionsBox.replaceChildren(...sessions.map(s => h("div", { class: "setting" },
    h("div", { class: "row-gap" }, icon("monitor", 18), h("div", {}, h("div", { class: "setting-label", text: s.current ? "อุปกรณ์นี้" : "อุปกรณ์อื่น" }), h("p", { class: "muted", text: `ใช้งานล่าสุด ${relTime(s.last_seen_at)}` }))),
    !s.current && h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: async () => { try { await api.deleteSession(s.id); rerender(); } catch (e) { err(e); } } }, "ออกจากระบบ"))))).catch(() => sessionsBox.replaceChildren(h("p", { class: "muted", text: "โหลดไม่สำเร็จ" })));
  api.activity().then(({ activity }) => activityBox.replaceChildren(...(activity.length ? activity.slice(0, 25).map(x => h("div", { class: `log-row${BAD.has(x.action) ? " bad" : ""}` },
    h("span", { class: "log-main", text: ACTIVITY[x.action] || x.action }), x.meta?.newDevice && h("span", { class: "badge badge-warn", text: "อุปกรณ์ใหม่" }),
    h("span", { class: "muted log-meta", text: x.meta?.ua || "" }), h("span", { class: "muted log-time", text: relTime(x.createdAt), title: fmtDate(x.createdAt) }))) : [h("p", { class: "muted", text: "ยังไม่มีกิจกรรม" })]))).catch(() => activityBox.replaceChildren(h("p", { class: "muted", text: "โหลดไม่สำเร็จ" })));

  const passkeyBox = h("div", { class: "stack-sm" }, h("p", { class: "muted", text: "กำลังโหลด…" }));
  const tokenBox = h("div", { class: "stack-sm" }, h("p", { class: "muted", text: "กำลังโหลด…" }));
  api.passkeys().then(({ passkeys }) => passkeyBox.replaceChildren(...(passkeys.length ? passkeys.map(k => h("div", { class: "setting" },
    h("div", { class: "row-gap" }, icon("key", 18), h("div", {}, h("div", { class: "setting-label", text: k.name }), h("p", { class: "muted", text: `เพิ่มเมื่อ ${fmtDate(k.createdAt)}${k.lastUsedAt ? `, ใช้ล่าสุด ${relTime(k.lastUsedAt)}` : ""}` }))),
    h("div", { class: "row-gap" }, k.canUnlock ? pill(true, "ปลดล็อกได้", "") : h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => enablePasskeyUnlock(k) }, "ใช้ปลดล็อก"),
      h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => removePasskey(k) }, "ลบ")))) : [h("p", { class: "muted", text: "ยังไม่มี Passkey" })]))).catch(() => passkeyBox.replaceChildren(h("p", { class: "muted", text: "โหลดไม่สำเร็จ" })));
  api.apiTokens().then(({ tokens }) => tokenBox.replaceChildren(...(tokens.length ? tokens.map(t => h("div", { class: "setting" },
    h("div", { class: "row-gap" }, icon("layers", 18), h("div", {}, h("div", { class: "setting-label", text: t.name }), h("p", { class: "muted", text: t.lastUsedAt ? `ใช้ล่าสุด ${relTime(t.lastUsedAt)}` : "ยังไม่เคยใช้" }))),
    h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => revokeExtensionToken(t) }, "เพิกถอน"))) : [h("p", { class: "muted", text: "ยังไม่มีโทเค็น" })]))).catch(() => tokenBox.replaceChildren(h("p", { class: "muted", text: "โหลดไม่สำเร็จ" })));

  const u = state.user;
  clear(root).append(h("section", { class: "page" }, head("ความปลอดภัย", scanBtn),
    h("div", { class: "security-top card" }, h("div", { class: `big-score ${score >= 80 ? "good" : score >= 55 ? "ok" : "bad"}` }, h("span", { class: "big-score-num", text: String(score) }), h("span", { text: "/100" })),
      h("div", {}, h("h2", { text: score >= 80 ? "Vault ของคุณอยู่ในเกณฑ์ดี" : score >= 55 ? "ยังมีจุดที่ควรปรับปรุง" : "ควรแก้ไขโดยเร็ว" }),
        h("p", { class: "muted", text: `วิเคราะห์จาก ${a.liveCount} บัญชีในเครื่องของคุณ ไม่มีข้อมูลถูกส่งออก` }))),
    a.account.length > 0 && card("ควรทำต่อ", "สิ่งที่ยังไม่ได้ตั้งค่า", h("ul", { class: "issue-list" }, a.account.map(x => h("li", { class: "issue-row static" }, icon("shield-alert", 18, "warn-ico"), h("span", { class: "item-title", text: x.title }), h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => ({ no2fa: setup2fa, norecovery: createRecoveryKey, nobackup: () => exportBackup().catch(err) })[x.id]() }, "แก้ไข"))))),
    issueSection("รหัสที่เคยรั่วไหล", "พบในฐานข้อมูลรหัสที่รั่ว ควรเปลี่ยนทันที", [...state.breached], "danger"),
    issueSection("รหัสผ่านอ่อน", "เดาง่ายหรือสั้นเกินไป", [...a.weak], "danger"),
    issueSection("ใช้รหัสซ้ำ", "รหัสเดียวกันถูกใช้หลายบัญชี ถ้ารั่วที่หนึ่ง บัญชีอื่นเสี่ยงไปด้วย", [...a.reused], "warn"),
    issueSection("รหัสเก่า", "ไม่ได้เปลี่ยนมานานกว่า 1 ปี", [...a.old], "muted"),
    !a.account.length && !a.weak.size && !a.reused.size && !a.old.size && !state.breached.size && a.liveCount > 0 ? card("ไม่พบปัญหา", "รหัสผ่านทั้งหมดผ่านการตรวจ") : null,
    card("ตั้งค่าการป้องกัน", "ตัวกู้คืนและการยืนยันตัวตน",
      setting("การยืนยันตัวตนสองชั้น (2FA)", u.totpEnabled ? `เปิดอยู่ เหลือรหัสสำรอง ${u.backupCodesLeft} รหัส` : "ต้องใช้รหัสจากแอป Authenticator ตอนเข้าสู่ระบบ",
        h("div", { class: "row-gap" }, pill(u.totpEnabled, "เปิด", "ปิด"), u.totpEnabled ? [h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: regenerateBackupCodes }, "รหัสสำรองใหม่"), h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: disable2fa }, "ปิด")] : h("button", { class: "btn btn-primary btn-sm", type: "button", onclick: setup2fa }, "เปิดใช้งาน"))),
      setting("Recovery Key", "ใช้กู้ Vault เมื่อลืม Master Password", h("div", { class: "row-gap" }, pill(u.hasRecovery, "สร้างแล้ว", "ยังไม่มี"), h("button", { class: `btn btn-${u.hasRecovery ? "secondary" : "primary"} btn-sm`, type: "button", onclick: createRecoveryKey }, u.hasRecovery ? "สร้างใหม่" : "สร้างเลย"))),
      setting("Master Password", "รหัสที่ปลดล็อก Vault ไม่เคยถูกส่งออกจากเบราว์เซอร์", h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: changeMaster }, "เปลี่ยน")),
      setting("รหัสผ่านเข้าสู่ระบบ", "ใช้ยืนยันตัวตนกับเซิร์ฟเวอร์", h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: changeLoginPassword }, "เปลี่ยน"))),
    card("Passkey", "ยืนยันตัวตนตอนเข้าสู่ระบบด้วยอุปกรณ์ และปลดล็อก Vault โดยไม่ต้องพิมพ์ Master Password (ถ้าอุปกรณ์รองรับ)", passkeyBox,
      h("div", {}, h("button", { class: "btn btn-primary btn-sm needs-online", type: "button", onclick: addPasskey }, icon("plus", 15), "เพิ่ม Passkey"))),
    card("ส่วนขยายเบราว์เซอร์", "โทเค็นแบบอ่านอย่างเดียวสำหรับส่วนขยาย MyVault (โฟลเดอร์ extension/ ในโปรเจกต์)", tokenBox,
      h("div", {}, h("button", { class: "btn btn-secondary btn-sm needs-online", type: "button", onclick: createExtensionToken }, icon("plus", 15), "สร้างโทเค็น"))),
    card("อุปกรณ์ที่เข้าสู่ระบบ", null, sessionsBox),
    card("กิจกรรมล่าสุด", "เก็บไว้ 180 วัน ไม่มีข้อมูลรหัสผ่านหรือที่อยู่ IP จริง", activityBox)));
}

// ---------- generator ----------
export function renderGenerator(root) {
  clear(root).append(h("section", { class: "page page-narrow" }, head("ตัวสร้างรหัสผ่าน"), h("section", { class: "card" }, generatorPanel())));
}

// ---------- settings ----------
export function renderSettings(root) {
  const select = (key, options, parse = (v) => v) => h("select", { "aria-label": key, onchange: (e) => setSetting(key, parse(e.target.value)) }, options.map(([v, l]) => h("option", { value: v, selected: String(settings[key]) === String(v) }, l)));
  clear(root).append(h("section", { class: "page page-narrow" }, head("ตั้งค่า"),
    card("การแสดงผล", null,
      setting("ธีม", "ปรับตามอุปกรณ์โดยอัตโนมัติ", select("theme", [["system", "ตามอุปกรณ์"], ["light", "สว่าง"], ["dark", "มืด"]])),
      setting("มุมมองรายการ", null, select("view", [["cards", "การ์ด"], ["list", "รายการ"]])),
      setting("แสดงโลโก้เว็บไซต์", "เซิร์ฟเวอร์ของคุณจะดึง favicon ของเว็บที่คุณบันทึกไว้ (ปิดไว้เพื่อความเป็นส่วนตัว)", select("favicons", [[false, "ปิด"], [true, "เปิด"]], (v) => v === "true"))),
    card("ความปลอดภัยบนเครื่องนี้", "ตั้งค่าเก็บเฉพาะในเบราว์เซอร์นี้",
      setting("ล็อกอัตโนมัติเมื่อไม่ได้ใช้งาน", "ล็อก Vault และล้างข้อมูลถอดรหัสออกจากหน่วยความจำ", select("autoLockMin", [[1, "1 นาที"], [5, "5 นาที"], [15, "15 นาที"], [30, "30 นาที"]], Number)),
      setting("ล้างคลิปบอร์ดหลังคัดลอกรหัส", null, select("clipboardSec", [[10, "10 วินาที"], [30, "30 วินาที"], [60, "60 วินาที"], [0, "ไม่ล้าง"]], Number))),
    card("โหมดออฟไลน์", "เก็บสำเนาที่เข้ารหัสไว้ในเบราว์เซอร์นี้ เพื่อเปิดอ่านได้เมื่อไม่มีอินเทอร์เน็ต (อ่านอย่างเดียว ต้องใช้ Master Password)",
      setting("เก็บสำเนาออฟไลน์", "สำเนามีเฉพาะข้อมูลที่เข้ารหัสและชื่อแพลตฟอร์ม ปิดแล้วสำเนาจะถูกลบทันที", select("offlineCache", [[true, "เปิด"], [false, "ปิด"]], (v) => v === "true"))),
    card("สำรองและนำเข้าข้อมูล", state.user.lastBackupAt ? `สำรองล่าสุด ${fmtDate(state.user.lastBackupAt)}` : "ยังไม่เคยสำรองข้อมูล",
      setting("สำรองข้อมูล", "ไฟล์ .json ที่เข้ารหัสไว้ เก็บไว้ที่อื่นนอกเครื่องนี้", h("button", { class: "btn btn-primary btn-sm", type: "button", onclick: () => exportBackup().catch(err) }, icon("download", 15), "ดาวน์โหลด")),
      setting("กู้คืนจากไฟล์สำรอง", "นำรายการจากไฟล์สำรอง MyVault กลับมา", h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: restoreBackup }, icon("upload", 15), "เลือกไฟล์")),
      setting("นำเข้าจากโปรแกรมอื่น", "Bitwarden, Chrome/Edge, 1Password, LastPass, CSV", h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: importFromOtherManager }, icon("upload", 15), "นำเข้า"))),
    card("บัญชี", `เข้าสู่ระบบในชื่อ ${state.user.email}`,
      setting("ออกจากระบบทุกอุปกรณ์", "ใช้เมื่อสงสัยว่ามีคนอื่นเข้าถึงบัญชี", h("button", { class: "btn btn-danger btn-sm", type: "button", onclick: async () => { if (await confirmDialog({ title: "ออกจากระบบทุกอุปกรณ์?", message: "ทุกอุปกรณ์รวมถึงเครื่องนี้จะต้องเข้าสู่ระบบใหม่", confirmLabel: "ออกจากระบบทั้งหมด", danger: true })) { await api.logoutAll().catch(() => {}); bus.emit("loggedout"); } } }, "ออกจากระบบทั้งหมด")),
      setting("คีย์ลัด", "กด ? ที่ใดก็ได้", h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => bus.emit("help") }, "ดูคีย์ลัด"))),
    h("p", { class: "muted center-text", text: "MyVault 2.0 เข้ารหัสฝั่งเบราว์เซอร์ด้วย AES-256-GCM และ Argon2id" })));
}
