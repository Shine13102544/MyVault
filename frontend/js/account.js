// Account protection flows (recovery key, master/login password, 2FA) and backup / restore / import.
import { h, openDialog, formDialog, toast, confirmDialog, meter } from "./ui.js";
import { icon } from "./icons.js";
import { api } from "./api.js";
import {
  unwrapRawKey, wrapForMaster, wrapForRecovery, unwrapWithRecovery, useRawKey, keyFromRaw, encryptPayload, decryptPayload,
  wrapWithPrf, unwrapWithPrf, encryptBytes, decryptBytes
} from "./crypto.js";
import { webauthnSupported, createPasskey, getPasskey, randomChallenge } from "./webauthn.js";
import { state, loadVault, normalize, copyText, rerender, bus } from "./store.js";
import { parseImport, hostOf } from "./importers.js";
import { normalizeTotpInput } from "./totp.js";
import { isAllowedUrl } from "./dialogs.js";

const MIN_MASTER = 16;
const wipe = (bytes) => { try { bytes.fill(0); } catch { /* ignore */ } };
const refreshUser = async () => { state.user = (await api.me()).user; bus.emit("user"); };

function download(filename, text, type = "text/plain") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: filename });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
const stamp = () => new Date().toISOString().slice(0, 10);

function secretsDialog({ title, description, lines, filename, mono }) {
  let handle;
  const ack = h("input", { type: "checkbox", id: "ack" });
  const done = h("button", { class: "btn btn-primary", type: "button", disabled: true, onclick: () => handle.close() }, "เสร็จสิ้น");
  ack.addEventListener("change", () => { done.disabled = !ack.checked; });
  handle = openDialog({
    title, description, closable: false, wide: true,
    body: h("div", { class: "stack" },
      h("div", { class: `secret-grid${mono ? " secret-grid-wide" : ""}` }, lines.map(l => h("code", { class: "secret-chip", text: l }))),
      h("div", { class: "row-gap" },
        h("button", { class: "btn btn-secondary", type: "button", onclick: () => copyText(lines.join(mono ? "-" : "\n"), { label: "คัดลอกแล้ว", secret: true }) }, icon("copy", 16), "คัดลอก"),
        h("button", { class: "btn btn-secondary", type: "button", onclick: () => download(filename, `${title}\n\n${lines.join(mono ? "-" : "\n")}\n`) }, icon("download", 16), "ดาวน์โหลดเป็นไฟล์")),
      h("label", { class: "check-row", for: "ack" }, ack, h("span", { text: "ฉันบันทึกไว้ในที่ปลอดภัยแล้ว (แยกจากอุปกรณ์นี้)" })), done)
  });
}
export const showRecoveryKey = (key) => secretsDialog({
  title: "Recovery Key ของคุณ", mono: true, filename: `myvault-recovery-key-${stamp()}.txt`, lines: [key],
  description: "ใช้กู้ Vault เมื่อลืม Master Password จะแสดงครั้งเดียวเท่านั้น จดลงกระดาษหรือเก็บในที่ปลอดภัย อย่าเก็บไว้ในเครื่องเดียวกับ Vault"
});
export const showBackupCodes = (codes) => secretsDialog({
  title: "รหัสสำรองสำหรับ 2FA", filename: `myvault-2fa-backup-codes-${stamp()}.txt`, lines: codes,
  description: "ใช้แทนรหัสจากแอป Authenticator เมื่อโทรศัพท์หาย แต่ละรหัสใช้ได้ครั้งเดียว และจะแสดงครั้งเดียวเท่านั้น"
});

const passwordFieldRules = (v, label = "Master Password") => {
  if (v.newPassword.length < MIN_MASTER) throw new Error(`${label}ใหม่ต้องมีอย่างน้อย ${MIN_MASTER} ตัวอักษร`);
  if (v.newPassword !== v.confirm) throw new Error("รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน");
};

// ---------- Master Password re-authentication ----------
export function askMaster(reason) {
  return new Promise(resolve => {
    let ok = false;
    formDialog({
      title: "ยืนยัน Master Password", description: reason,
      fields: [{ name: "master", label: "Master Password", type: "password", autocomplete: "current-password" }],
      submitLabel: "ยืนยัน", busyLabel: "กำลังตรวจสอบ…",
      async onSubmit(v) {
        const env = (await api.envelope()).envelope;
        const raw = await unwrapRawKey(v.master, env);
        ok = true; resolve(raw);
      }
    }).dialog.addEventListener("close", () => { if (!ok) resolve(null); });
  });
}

// ---------- recovery key ----------
export function createRecoveryKey() {
  formDialog({
    title: state.user.hasRecovery ? "สร้าง Recovery Key ใหม่" : "สร้าง Recovery Key",
    description: state.user.hasRecovery ? "Recovery Key เดิมจะใช้ไม่ได้อีกทันทีที่สร้างอันใหม่" : "คีย์สำรองสำหรับกู้ Vault เมื่อลืม Master Password",
    fields: [
      { name: "master", label: "Master Password", type: "password", autocomplete: "current-password" },
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }
    ],
    submitLabel: "สร้างคีย์", busyLabel: "กำลังสร้าง…",
    async onSubmit(v) {
      const raw = await unwrapRawKey(v.master, (await api.envelope()).envelope);
      const rec = await wrapForRecovery(raw); wipe(raw);
      await api.setRecovery({ loginPassword: v.loginPassword, wrappedKey: rec.wrappedKey, iv: rec.iv });
      await refreshUser(); rerender();
      showRecoveryKey(rec.recoveryKey);
    }
  });
}

// ---------- change passwords ----------
export function changeMaster() {
  formDialog({
    title: "เปลี่ยน Master Password",
    description: "ข้อมูลใน Vault ไม่ต้องเข้ารหัสใหม่ และ Recovery Key เดิมยังใช้ได้ อุปกรณ์อื่นจะถูกออกจากระบบ",
    fields: [
      { name: "master", label: "Master Password ปัจจุบัน", type: "password", autocomplete: "current-password" },
      { name: "newPassword", label: "Master Password ใหม่", type: "password", autocomplete: "new-password", meter: true, hint: `อย่างน้อย ${MIN_MASTER} ตัวอักษร แนะนำวลีสุ่มยาว ๆ` },
      { name: "confirm", label: "ยืนยัน Master Password ใหม่", type: "password", autocomplete: "new-password" },
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }
    ],
    submitLabel: "เปลี่ยนรหัส", busyLabel: "กำลังเข้ารหัสใหม่…",
    async onSubmit(v) {
      passwordFieldRules(v);
      if (v.newPassword === v.master) throw new Error("Master Password ใหม่ต้องต่างจากเดิม");
      if (v.newPassword === v.loginPassword) throw new Error("Master Password ต้องไม่ซ้ำกับรหัสผ่านเข้าสู่ระบบ");
      const raw = await unwrapRawKey(v.master, (await api.envelope()).envelope);
      const wrapped = await wrapForMaster(raw, v.newPassword); wipe(raw);
      await api.rewrap({ loginPassword: v.loginPassword, ...wrapped });
      toast("เปลี่ยน Master Password แล้ว", { kind: "success" });
    }
  });
}

export function changeLoginPassword() {
  formDialog({
    title: "เปลี่ยนรหัสผ่านเข้าสู่ระบบ", description: "อุปกรณ์อื่นจะถูกออกจากระบบ",
    fields: [
      { name: "currentPassword", label: "รหัสผ่านปัจจุบัน", type: "password", autocomplete: "current-password" },
      { name: "newPassword", label: "รหัสผ่านใหม่", type: "password", autocomplete: "new-password", meter: true, hint: "อย่างน้อย 14 ตัวอักษร" },
      { name: "confirm", label: "ยืนยันรหัสผ่านใหม่", type: "password", autocomplete: "new-password" }
    ],
    submitLabel: "เปลี่ยนรหัสผ่าน",
    async onSubmit(v) {
      if (v.newPassword.length < 14) throw new Error("รหัสผ่านใหม่ต้องมีอย่างน้อย 14 ตัวอักษร");
      if (v.newPassword !== v.confirm) throw new Error("รหัสผ่านใหม่ทั้งสองช่องไม่ตรงกัน");
      await api.changeLoginPassword({ currentPassword: v.currentPassword, newPassword: v.newPassword });
      toast("เปลี่ยนรหัสผ่านเข้าสู่ระบบแล้ว", { kind: "success" });
    }
  });
}

/** From the unlock screen: forgot the Master Password, recover with the Recovery Key. */
export function forgotMaster(onRecovered) {
  formDialog({
    title: "กู้คืนด้วย Recovery Key", description: "กรอก Recovery Key แล้วตั้ง Master Password ใหม่ ข้อมูลทั้งหมดจะยังอยู่ครบ",
    fields: [
      { name: "recoveryKey", label: "Recovery Key", placeholder: "XXXX-XXXX-XXXX-…", hint: "52 ตัวอักษร ตัวพิมพ์ใหญ่ A–Z และเลข 2–7" },
      { name: "newPassword", label: "Master Password ใหม่", type: "password", autocomplete: "new-password", meter: true },
      { name: "confirm", label: "ยืนยัน Master Password ใหม่", type: "password", autocomplete: "new-password" },
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }
    ],
    submitLabel: "กู้คืนและตั้งรหัสใหม่", busyLabel: "กำลังกู้คืน…",
    async onSubmit(v) {
      passwordFieldRules(v);
      let env;
      try { env = (await api.recoveryEnvelope()).envelope; } catch { throw new Error("บัญชีนี้ยังไม่เคยสร้าง Recovery Key จึงกู้คืนไม่ได้"); }
      const raw = await unwrapWithRecovery(v.recoveryKey, env);
      const wrapped = await wrapForMaster(raw, v.newPassword);
      await api.rewrap({ loginPassword: v.loginPassword, ...wrapped });
      await useRawKey(raw); wipe(raw);
      toast("กู้คืนสำเร็จ ตั้ง Master Password ใหม่แล้ว", { kind: "success" });
      await onRecovered();
    }
  });
}

// ---------- two-factor ----------
function qrNode(text) {
  try {
    const qr = window.qrcode(0, "M"); qr.addData(text); qr.make();
    const doc = new DOMParser().parseFromString(qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true }), "image/svg+xml");
    const svg = document.importNode(doc.documentElement, true);
    svg.setAttribute("class", "qr"); svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "QR code สำหรับแอป Authenticator");
    return svg;
  } catch { return h("p", { class: "muted", text: "สร้าง QR ไม่ได้ ใช้รหัสด้านล่างแทน" }); }
}

export function setup2fa() {
  formDialog({
    title: "เปิดการยืนยันตัวตนสองชั้น", description: "ใช้แอป Authenticator (เช่น Google Authenticator, Aegis, 1Password) สร้างรหัส 6 หลักตอนเข้าสู่ระบบ",
    fields: [{ name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }],
    submitLabel: "ต่อไป",
    async onSubmit(v) {
      const s = await api.setup2fa(v.loginPassword);
      const code = h("input", { id: "tf-code", inputmode: "numeric", autocomplete: "one-time-code", maxlength: 6, placeholder: "000000", class: "code-input", "aria-label": "รหัส 6 หลัก" });
      const error = h("div", { class: "form-error hidden", role: "alert" });
      const go = h("button", { class: "btn btn-primary", type: "submit" }, "ยืนยันและเปิดใช้งาน");
      const form = h("form", { class: "stack" }, h("div", { class: "qr-wrap" }, qrNode(s.uri)),
        h("div", { class: "field" }, h("label", { text: "หรือกรอกรหัสนี้ในแอปเอง" }), h("code", { class: "secret-chip", text: s.secret.match(/.{1,4}/g).join(" ") })),
        h("div", { class: "field" }, h("label", { for: "tf-code", text: "รหัส 6 หลักจากแอป" }), code), error, go);
      const handle = openDialog({ title: "สแกน QR code", body: form });
      form.addEventListener("submit", async (e) => {
        e.preventDefault(); go.disabled = true; error.classList.add("hidden");
        try {
          const r = await api.enable2fa(code.value);
          handle.close(); await refreshUser(); rerender(); showBackupCodes(r.backupCodes);
        } catch (err) { error.textContent = err.message; error.classList.remove("hidden"); go.disabled = false; }
      });
      setTimeout(() => code.focus(), 30);
    }
  });
}

export function disable2fa() {
  formDialog({
    title: "ปิดการยืนยันตัวตนสองชั้น", danger: true, description: "บัญชีจะปลอดภัยน้อยลง ต้องใช้รหัสจากแอป Authenticator เพื่อยืนยัน",
    fields: [
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" },
      { name: "code", label: "รหัส 6 หลักจากแอป", inputmode: "numeric", autocomplete: "one-time-code" }
    ],
    submitLabel: "ปิด 2FA",
    async onSubmit(v) { await api.disable2fa(v); await refreshUser(); rerender(); toast("ปิด 2FA แล้ว", { kind: "info" }); }
  });
}

export function regenerateBackupCodes() {
  formDialog({
    title: "สร้างรหัสสำรองชุดใหม่", description: "ชุดเดิมจะใช้ไม่ได้อีก",
    fields: [
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" },
      { name: "code", label: "รหัส 6 หลักจากแอป", inputmode: "numeric", autocomplete: "one-time-code" }
    ],
    submitLabel: "สร้างรหัสใหม่",
    async onSubmit(v) { const r = await api.backupCodes(v); await refreshUser(); rerender(); showBackupCodes(r.backupCodes); }
  });
}

// ---------- backup export ----------
export async function exportBackup() {
  const env = (await api.envelope()).envelope;
  const attachments = [];
  for (const i of state.items.filter(x => !x.broken)) for (const f of i.data.files) {
    try { const { attachment } = await api.getAttachment(f.id); attachments.push(attachment); } catch { /* file missing on server: skip */ }
  }
  const data = {
    format: "MyVault encrypted backup", version: 2, attachments, exportedAt: new Date().toISOString(), account: state.user.email,
    keyEnvelope: { salt: env.salt, kdf: env.kdf, wrappedKey: env.wrappedKey, iv: env.iv },
    platforms: state.platforms.map(p => ({ id: p.id, name: p.name, website_url: p.website_url, icon_key: p.icon_key })),
    items: state.items.filter(i => !i.broken).map(i => ({ id: i.id, platform_id: i.platform_id, encrypted_payload: i.encrypted_payload, payload_iv: i.payload_iv, enc_version: i.enc_version || 2, created_at: i.created_at, updated_at: i.updated_at }))
  };
  download(`myvault-backup-${stamp()}.json`, JSON.stringify(data, null, 2), "application/json");
  await api.markBackup(); await refreshUser(); rerender();
  toast(`สำรองข้อมูลแล้ว (${data.items.length} รายการ) ไฟล์นี้เข้ารหัสไว้ เก็บแยกจากเครื่องนี้`, { kind: "success", timeout: 7000 });
}

// ---------- shared writer for restore / import ----------
async function saveEncrypted(entries, onProgress) {
  let saved = 0, skipped = 0;
  for (let n = 0; n < entries.length; n += 100) {
    const rows = [];
    for (const e of entries.slice(n, n + 100)) {
      const enc = await encryptPayload(e.data, e.id);
      if (enc.encryptedPayload.length > 19500) { skipped++; continue; }
      rows.push({ id: e.id, platformId: e.platformId || null, ...enc });
    }
    if (rows.length) await api.saveItems(rows);
    saved += rows.length; onProgress?.(Math.min(n + 100, entries.length), entries.length);
  }
  return { saved, skipped };
}
const progressBar = () => { const bar = h("progress", { max: 100, value: 0, class: "progress" }); const label = h("p", { class: "muted", text: "" }); return { node: h("div", { class: "stack-sm" }, bar, label), set: (d, t) => { bar.max = t; bar.value = d; label.textContent = `${d} / ${t}`; } }; };

async function ensurePlatforms(names) {
  const lower = new Map(state.platforms.map(p => [p.name.toLowerCase(), p.id]));
  const missing = [...new Set(names.filter(n => n && !lower.has(n.toLowerCase())))];
  for (let n = 0; n < missing.length; n += 200) {
    const res = await api.addPlatforms(missing.slice(n, n + 200).map(name => ({ name: name.slice(0, 80), websiteUrl: "" })));
    res.platforms.forEach(p => lower.set(p.name.toLowerCase(), p.id));
  }
  return lower;
}

// ---------- backup restore ----------
export function restoreBackup() {
  const file = h("input", { type: "file", accept: ".json,application/json", id: "rs-file" });
  const info = h("div", { class: "stack-sm" });
  const masterField = h("input", { type: "password", id: "rs-master", autocomplete: "off", placeholder: "Master Password ของไฟล์สำรอง" });
  const masterRow = h("div", { class: "field hidden" }, h("label", { for: "rs-master", text: "ไฟล์นี้ใช้ Master Password ต่างจากบัญชีนี้" }), masterField);
  const overwrite = h("input", { type: "checkbox", id: "rs-over" });
  const error = h("div", { class: "form-error hidden", role: "alert" });
  const go = h("button", { class: "btn btn-primary", type: "button", disabled: true }, "เริ่มกู้คืน");
  const prog = progressBar();
  let data = null, needMaster = false;

  const handle = openDialog({
    title: "กู้คืนจากไฟล์สำรอง", description: "ข้อมูลในไฟล์ถูกเข้ารหัสไว้แล้ว ไม่มีอะไรถูกส่งออกไปนอกเบราว์เซอร์",
    body: h("div", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "rs-file", text: "ไฟล์สำรอง (.json)" }), file), info, masterRow,
      h("label", { class: "check-row", for: "rs-over" }, overwrite, h("span", { text: "เขียนทับรายการที่มีอยู่แล้ว (ปกติจะข้ามรายการที่มีอยู่)" })), error, prog.node, go)
  });
  prog.node.classList.add("hidden");

  file.addEventListener("change", async () => {
    error.classList.add("hidden"); go.disabled = true; info.replaceChildren(); masterRow.classList.add("hidden");
    try {
      data = JSON.parse(await file.files[0].text());
      if (data.format !== "MyVault encrypted backup" || !Array.isArray(data.items) || !data.keyEnvelope) throw new Error("นี่ไม่ใช่ไฟล์สำรองของ MyVault");
      const probe = data.items.slice(0, 5);
      let okCount = 0;
      for (const it of probe) { try { await decryptPayload(it); okCount++; } catch { /* other vault */ } }
      needMaster = probe.length > 0 && okCount < probe.length;
      masterRow.classList.toggle("hidden", !needMaster);
      info.replaceChildren(h("p", { text: `พบ ${data.items.length} รายการ และ ${data.platforms?.length || 0} แพลตฟอร์ม` }), h("p", { class: "muted", text: `สำรองเมื่อ ${new Date(data.exportedAt).toLocaleString("th-TH")}` }));
      go.disabled = false;
    } catch (e) { error.textContent = e.message || "อ่านไฟล์ไม่ได้"; error.classList.remove("hidden"); }
  });

  go.addEventListener("click", async () => {
    go.disabled = true; error.classList.add("hidden"); prog.node.classList.remove("hidden");
    try {
      let key; // undefined → current vault key
      if (needMaster) { const raw = await unwrapRawKey(masterField.value, data.keyEnvelope); key = await keyFromRaw(raw); wipe(raw); }
      const existing = new Set(state.items.map(i => i.id));
      const map = await ensurePlatforms((data.platforms || []).map(p => p.name));
      const idToName = Object.fromEntries((data.platforms || []).map(p => [p.id, p.name.toLowerCase()]));
      state.platforms = (await api.platforms()).platforms;
      const byName = new Map(state.platforms.map(p => [p.name.toLowerCase(), p.id]));
      const entries = [];
      let failed = 0;
      for (const it of data.items) {
        if (existing.has(it.id) && !overwrite.checked) continue;
        try { entries.push({ id: it.id, platformId: byName.get(idToName[it.platform_id]) || null, data: normalize(await decryptPayload(it, key)) }); } catch { failed++; }
      }
      if (!entries.length && failed) throw new Error("ถอดรหัสไฟล์สำรองไม่ได้ ตรวจสอบ Master Password ของไฟล์นี้");
      const res = await saveEncrypted(entries, prog.set);
      const restored = new Set(entries.map(e => e.id)); let files = 0;
      for (const att of data.attachments || []) {
        if (!restored.has(att.itemId)) continue;
        try {
          let blob = { encryptedBlob: att.encryptedBlob, iv: att.iv }, bytes;
          if (key) { bytes = await decryptBytes(att, att.id, key); blob = await encryptBytes(bytes, att.id); }
          await api.saveAttachment({ id: att.id, itemId: att.itemId, encryptedBlob: blob.encryptedBlob, iv: blob.iv, size: bytes ? bytes.length : Math.max(0, Math.floor(att.encryptedBlob.length * 0.75) - 16) });
          files++;
        } catch { /* skip unreadable attachment */ }
      }
      await loadVault(); rerender(); handle.close();
      toast(`กู้คืน ${res.saved} รายการ${files ? ` และไฟล์แนบ ${files} ไฟล์` : ""}${failed ? `, ข้าม ${failed} ที่เสียหาย` : ""}`, { kind: "success", timeout: 7000 });
    } catch (e) { error.textContent = e.message; error.classList.remove("hidden"); go.disabled = false; prog.node.classList.add("hidden"); }
  });
}

// ---------- import from other managers ----------
export function importFromOtherManager() {
  const file = h("input", { type: "file", accept: ".csv,.json,text/csv,application/json", id: "im-file" });
  const info = h("div", { class: "stack-sm" });
  const error = h("div", { class: "form-error hidden", role: "alert" });
  const go = h("button", { class: "btn btn-primary", type: "button", disabled: true }, "นำเข้า");
  const prog = progressBar(); prog.node.classList.add("hidden");
  let entries = [];
  // Same title + username counts as a duplicate unless both entries name different websites.
  const have = new Map();
  const note = (t, u, url) => { const k = `${t.toLowerCase()}|${u.toLowerCase()}`; have.set(k, (have.get(k) || new Set()).add(hostOf(url))); };
  const isDup = (t, u, url) => { const hosts = have.get(`${t.toLowerCase()}|${u.toLowerCase()}`); const host = hostOf(url); return !!hosts && (hosts.has(host) || hosts.has("") || host === ""); };

  const handle = openDialog({
    title: "นำเข้าจากโปรแกรมอื่น", wide: true,
    description: "รองรับ Bitwarden (CSV/JSON), Chrome/Edge, 1Password, LastPass และ CSV ทั่วไป ไฟล์เหล่านี้ไม่ได้เข้ารหัส ควรลบทิ้งทันทีหลังนำเข้า",
    body: h("div", { class: "stack" }, h("div", { class: "field" }, h("label", { for: "im-file", text: "เลือกไฟล์" }), file), info, error, prog.node, go)
  });

  file.addEventListener("change", async () => {
    error.classList.add("hidden"); go.disabled = true; info.replaceChildren();
    try {
      const parsed = parseImport(await file.files[0].text(), file.files[0].name);
      have.clear(); state.items.forEach(i => note(i.data.title, i.data.username, i.data.url));
      const fresh = []; let dupes = 0;
      for (const e of parsed) { if (isDup(e.title, e.username, e.url)) dupes++; else { note(e.title, e.username, e.url); fresh.push(e); } }
      entries = fresh;
      const logins = fresh.filter(e => e.type === "login").length;
      info.replaceChildren(...[h("p", { text: `พร้อมนำเข้า ${fresh.length} รายการ (บัญชี ${logins}, โน้ต ${fresh.length - logins})` }),
        dupes ? h("p", { class: "muted", text: `ข้าม ${dupes} รายการที่ซ้ำกับที่มีอยู่` }) : null].filter(Boolean));
      go.disabled = fresh.length === 0;
    } catch (e) { error.textContent = e.message || "อ่านไฟล์ไม่ได้"; error.classList.remove("hidden"); }
  });

  go.addEventListener("click", async () => {
    go.disabled = true; prog.node.classList.remove("hidden"); error.classList.add("hidden");
    try {
      const nameOf = (e) => (e.folder || hostOf(e.url) || "").slice(0, 80);
      const plat = await ensurePlatforms(entries.map(nameOf));
      const now = new Date().toISOString();
      const ready = entries.map(e => {
        let url = e.url, extra = "";
        if (url && !isAllowedUrl(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`)) { extra = `\n\nลิงก์เดิม: ${url}`; url = ""; }
        else if (url && !/^[a-z]+:\/\//i.test(url)) url = `https://${url}`;
        let totp = ""; try { totp = normalizeTotpInput(e.totp); } catch { /* skip invalid */ }
        return { id: crypto.randomUUID(), platformId: plat.get(nameOf(e).toLowerCase()) || null,
          data: normalize({ type: e.type, title: e.title, username: e.username, password: e.password, url, notes: (e.notes + extra).trim(), totp, favorite: e.favorite, passwordChangedAt: e.password ? now : null }) };
      });
      const res = await saveEncrypted(ready, prog.set);
      await loadVault(); rerender(); handle.close();
      toast(`นำเข้า ${res.saved} รายการแล้ว${res.skipped ? ` (ข้าม ${res.skipped} ที่ใหญ่เกินไป)` : ""} อย่าลืมลบไฟล์ต้นฉบับ`, { kind: "success", timeout: 8000 });
    } catch (e) { error.textContent = e.message; error.classList.remove("hidden"); go.disabled = false; }
  });
}


// ---------- passkeys ----------
async function setupPasskeyUnlock({ id, credentialId, prfSalt }, master, loginPassword) {
  const raw = await unwrapRawKey(master, (await api.envelope()).envelope);
  try {
    const { prf } = await getPasskey({ challenge: randomChallenge(), allowCredentials: [{ id: credentialId, type: "public-key" }], userVerification: "preferred" }, { prf: { salt: prfSalt } });
    if (!prf) throw new Error("Passkey นี้ไม่รองรับการปลดล็อก (ไม่มี PRF extension) ใช้เป็นตัวยืนยันตอนเข้าสู่ระบบได้อย่างเดียว");
    const w = await wrapWithPrf(raw, prf);
    await api.passkeyPrf(id, { loginPassword, wrappedKey: w.wrappedKey, iv: w.iv });
  } finally { wipe(raw); }
}

export function addPasskey() {
  if (!webauthnSupported()) return toast("เบราว์เซอร์นี้ไม่รองรับ Passkey", { kind: "error" });
  formDialog({
    title: "เพิ่ม Passkey", description: "ใช้ลายนิ้วมือ/ใบหน้า/PIN ของอุปกรณ์ หรือกุญแจความปลอดภัยแทนรหัสจากแอป Authenticator ตอนเข้าสู่ระบบ",
    fields: [
      { name: "name", label: "ชื่อที่จำได้", value: "Passkey ของฉัน" },
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" },
      { name: "unlock", label: "ใช้ปลดล็อก Vault ได้ด้วย (ไม่ต้องพิมพ์ Master Password)", type: "checkbox", value: true },
      { name: "master", label: "Master Password (จำเป็นเมื่อเปิดตัวเลือกด้านบน)", type: "password", autocomplete: "current-password", required: false }
    ],
    submitLabel: "ลงทะเบียน Passkey", busyLabel: "รอการยืนยันจากอุปกรณ์…",
    async onSubmit(v) {
      if (v.unlock && !v.master) throw new Error("กรอก Master Password เพื่อเปิดการปลดล็อกด้วย Passkey หรือยกเลิกตัวเลือก");
      const { options, token } = await api.passkeyRegisterOptions(v.loginPassword);
      const cred = await createPasskey(options);
      const res = await api.passkeyRegisterVerify({ token, response: cred, name: v.name.trim() || "Passkey" });
      let note = "";
      if (v.unlock) { try { await setupPasskeyUnlock(res, v.master, v.loginPassword); } catch (e) { note = ` (${e.message})`; } }
      await refreshUser(); rerender();
      toast(`เพิ่ม Passkey แล้ว${note}`, { kind: note ? "info" : "success", timeout: note ? 9000 : 3500 });
    }
  });
}

export function enablePasskeyUnlock(passkey) {
  formDialog({
    title: "ใช้ Passkey ปลดล็อก Vault", description: `จะผูก "${passkey.name}" กับ Vault ต้องยืนยันด้วยอุปกรณ์อีกครั้ง`,
    fields: [
      { name: "master", label: "Master Password", type: "password", autocomplete: "current-password" },
      { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }
    ],
    submitLabel: "เปิดใช้งาน", busyLabel: "รอการยืนยันจากอุปกรณ์…",
    async onSubmit(v) {
      const all = await api.passkeyMeta(passkey.id);
      await setupPasskeyUnlock({ id: passkey.id, credentialId: all.credentialId, prfSalt: all.prfSalt }, v.master, v.loginPassword);
      rerender(); toast("เปิดการปลดล็อกด้วย Passkey แล้ว", { kind: "success" });
    }
  });
}

export function removePasskey(passkey) {
  formDialog({
    title: `ลบ Passkey "${passkey.name}"`, danger: true, description: "จะใช้ Passkey นี้เข้าสู่ระบบหรือปลดล็อกไม่ได้อีก",
    fields: [{ name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }],
    submitLabel: "ลบ Passkey",
    async onSubmit(v) { await api.passkeyDelete(passkey.id, v.loginPassword); await refreshUser(); rerender(); toast("ลบ Passkey แล้ว"); }
  });
}

/** Unlock the vault with a passkey's PRF output (no Master Password typed). Returns true on success. */
export async function unlockWithPasskey() {
  const { credentials } = await api.passkeyUnlockInfo();
  if (!credentials.length) throw new Error("ยังไม่ได้เปิดการปลดล็อกด้วย Passkey");
  const { prf, response } = await getPasskey({
    challenge: randomChallenge(), userVerification: "preferred",
    allowCredentials: credentials.map(c => ({ id: c.credentialId, type: "public-key", transports: c.transports }))
  }, { prf: { byCredential: Object.fromEntries(credentials.map(c => [c.credentialId, c.prfSalt])) } });
  const used = credentials.find(c => c.credentialId === response.id);
  if (!prf || !used) throw new Error("Passkey นี้ไม่ให้ค่า PRF ใช้ปลดล็อกไม่ได้ กรุณาใช้ Master Password");
  const raw = await unwrapWithPrf(prf, used);
  await useRawKey(raw); wipe(raw);
  return true;
}

// ---------- browser extension tokens ----------
export function createExtensionToken() {
  formDialog({
    title: "สร้างโทเค็นสำหรับส่วนขยายเบราว์เซอร์", description: "โทเค็นอ่านได้เฉพาะข้อมูลที่เข้ารหัสแล้ว ส่วนขยายยังต้องใช้ Master Password ถอดรหัสเอง เพิกถอนได้ทุกเมื่อ",
    fields: [{ name: "name", label: "ชื่ออุปกรณ์/เบราว์เซอร์", value: "Chrome" }, { name: "loginPassword", label: "รหัสผ่านเข้าสู่ระบบ", type: "password", autocomplete: "current-password" }],
    submitLabel: "สร้างโทเค็น",
    async onSubmit(v) {
      const r = await api.createApiToken({ name: v.name.trim() || "Extension", loginPassword: v.loginPassword });
      rerender();
      secretsDialog({ title: "โทเค็นส่วนขยาย", mono: false, filename: "myvault-extension-token.txt", lines: [r.token],
        description: "วางโทเค็นนี้ในหน้าตั้งค่าของส่วนขยาย จะแสดงครั้งเดียวเท่านั้น" });
    }
  });
}
export function revokeExtensionToken(t) {
  confirmDialog({ title: `เพิกถอน "${t.name}"?`, message: "ส่วนขยายที่ใช้โทเค็นนี้จะเข้าถึงข้อมูลไม่ได้อีก", confirmLabel: "เพิกถอน", danger: true })
    .then(async (ok) => { if (ok) { await api.deleteApiToken(t.id); rerender(); toast("เพิกถอนแล้ว"); } }).catch(e => toast(e.message, { kind: "error" }));
}
