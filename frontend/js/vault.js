// Vault list + detail panel (also used for the trash).
import { h, clear, iconButton, mark, popover, confirmDialog, toast, meter, relTime, fmtDate } from "./ui.js";
import { icon } from "./icons.js";
import {
  state, settings, setSetting, TYPES, platformName, findItem, liveItems, trashItems, allTags, applyFilters, copyText, reveal, rerender, go,
  toggleFavorite, moveToTrash, restoreItem, deleteForever, updateItem, newItem, persistItem, analysis, securityScore, hostFor
} from "./store.js";
import { strength } from "./generator.js";
import { totpNow } from "./totp.js";
import { itemDialog, platformDialog, fmtSize } from "./dialogs.js";
import { api } from "./api.js";
import { decryptBytes } from "./crypto.js";
import { createRecoveryKey } from "./account.js";
import { exportBackup } from "./account.js";

let timers = [];
const stopTimers = () => { timers.forEach(clearInterval); timers = []; };
const err = (e) => toast(e.message || "เกิดข้อผิดพลาด", { kind: "error" });
const typeIcon = { login: "key", note: "note", card: "card" };

function badges(item, a) {
  const out = [];
  if (a.reused.has(item.id)) out.push(["รหัสซ้ำ", "warn"]);
  if (a.weak.has(item.id)) out.push(["รหัสอ่อน", "danger"]);
  if (state.breached.has(item.id)) out.push(["รหัสรั่ว", "danger"]);
  if (a.old.has(item.id)) out.push(["เก่ากว่า 1 ปี", "muted"]);
  return out.map(([t, k]) => h("span", { class: `badge badge-${k}`, text: t }));
}

function itemMenu(item, anchor) {
  const d = item.data;
  const entries = d.deletedAt
    ? [{ label: "กู้คืน", icon: "restore", onClick: () => restoreItem(item).catch(err) }, "sep",
       { label: "ลบถาวร", icon: "trash", danger: true, onClick: () => confirmDialog({ title: "ลบถาวร?", message: `"${d.title}" จะถูกลบและกู้คืนไม่ได้`, confirmLabel: "ลบถาวร", danger: true }).then(ok => ok && deleteForever(item).then(() => { go("/trash"); toast("ลบแล้ว"); }).catch(err)) }]
    : [d.url && { label: "เปิดเว็บไซต์", icon: "external", onClick: () => window.open(d.url, "_blank", "noopener,noreferrer") },
       { label: d.favorite ? "เอาออกจากรายการโปรด" : "เพิ่มในรายการโปรด", icon: "star", onClick: () => toggleFavorite(item).then(rerender).catch(err) },
       { label: "แก้ไข", icon: "pencil", onClick: () => itemDialog(item) },
       { label: "ทำสำเนา", icon: "copy", onClick: () => persistItem(newItem({ ...d, title: `${d.title} (สำเนา)`, history: [], deletedAt: null }, item.platform_id)).then(() => { rerender(); toast("ทำสำเนาแล้ว", { kind: "success" }); }).catch(err) },
       "sep", { label: "ย้ายไปถังขยะ", icon: "trash", danger: true, onClick: () => moveToTrash(item).catch(err) }].filter(Boolean);
  popover(anchor, entries);
}

function itemRow(item, selected, a) {
  const d = item.data;
  const quick = [];
  if (!d.deletedAt && d.type === "login") {
    if (d.username) quick.push(iconButton("user", "คัดลอกชื่อผู้ใช้", (e) => { e.stopPropagation(); copyText(d.username, { label: "คัดลอกชื่อผู้ใช้แล้ว" }); }));
    if (d.password) quick.push(iconButton("key", "คัดลอกรหัสผ่าน", (e) => { e.stopPropagation(); copyText(d.password, { label: "คัดลอกรหัสผ่านแล้ว", secret: true }); }));
  }
  const row = h("div", { class: `item-row${selected ? " selected" : ""}`, role: "listitem" },
    h("button", { class: "item-main", type: "button", "aria-current": selected ? "true" : null, onclick: () => go(`/${d.deletedAt ? "trash" : "vault"}/${item.id}`) },
      mark(d.title || "?", "md", hostFor(item)),
      h("span", { class: "item-text" },
        h("span", { class: "item-title" }, d.favorite && icon("star-fill", 13, "fav"), h("span", { text: d.title || "(ไม่มีชื่อ)" })),
        h("span", { class: "item-sub", text: d.type === "login" ? (d.username || platformName(item.platform_id) || "—") : (platformName(item.platform_id) || TYPES[d.type]) }),
        h("span", { class: "item-badges" }, d.type !== "login" && h("span", { class: "badge badge-muted" }, icon(typeIcon[d.type], 11), TYPES[d.type]), d.totp && h("span", { class: "badge badge-muted" }, icon("clock", 11), "2FA"), badges(item, a)))),
    h("div", { class: "item-actions" }, quick, iconButton("more", "เมนูเพิ่มเติม", (e) => { e.stopPropagation(); itemMenu(item, e.currentTarget); })));
  return row;
}

// ---------- detail panel ----------
function fieldRow(label, content, actions = []) {
  return h("div", { class: "kv" }, h("div", { class: "kv-label", text: label }), h("div", { class: "kv-body" }, h("div", { class: "kv-value" }, content), h("div", { class: "kv-actions" }, actions)));
}
function secretValue(key, text, mono = true) {
  const shown = state.revealed.has(key);
  return h("span", { class: `${mono ? "mono " : ""}secret${shown ? " shown" : ""}`, text: shown ? text : "•".repeat(Math.min(14, Math.max(8, text.length))) });
}
const revealBtn = (key) => iconButton(state.revealed.has(key) ? "eye-off" : "eye", state.revealed.has(key) ? "ซ่อน" : "แสดง", () => {
  if (state.revealed.has(key)) { clearTimeout(state.revealed.get(key)); state.revealed.delete(key); rerender(); } else { reveal(key); rerender(); }
});

function totpBlock(secret) {
  const ring = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  ring.setAttribute("viewBox", "0 0 36 36"); ring.setAttribute("class", "totp-ring"); ring.setAttribute("aria-hidden", "true");
  const bg = document.createElementNS(ring.namespaceURI, "circle"), fg = document.createElementNS(ring.namespaceURI, "circle");
  for (const [c, cls] of [[bg, "ring-bg"], [fg, "ring-fg"]]) { c.setAttribute("cx", 18); c.setAttribute("cy", 18); c.setAttribute("r", 15); c.setAttribute("class", cls); ring.append(c); }
  fg.setAttribute("stroke-dasharray", "94.2"); fg.setAttribute("transform", "rotate(-90 18 18)");
  const code = h("span", { class: "totp-code mono", text: "••• •••" }), secs = h("span", { class: "muted totp-secs" });
  let current = "";
  const tick = async () => {
    try {
      const r = await totpNow(secret);
      current = r.code; code.textContent = `${r.code.slice(0, 3)} ${r.code.slice(3)}`; secs.textContent = `${r.remaining} วิ`;
      fg.setAttribute("stroke-dashoffset", String(94.2 * (1 - r.remaining / r.period))); ring.classList.toggle("low", r.remaining <= 5);
    } catch { code.textContent = "secret ไม่ถูกต้อง"; }
  };
  tick(); timers.push(setInterval(tick, 1000));
  return fieldRow("รหัส 2FA", h("span", { class: "totp" }, ring, code, secs), [iconButton("copy", "คัดลอกรหัส 2FA", () => current && copyText(current, { label: "คัดลอกรหัส 2FA แล้ว" }))]);
}

function historyBlock(item) {
  const d = item.data;
  return h("details", { class: "history" }, h("summary", {}, icon("history", 15), `ประวัติรหัสผ่าน (${d.history.length})`),
    d.history.map((entry, i) => { const key = `${item.id}:h${i}`;
      return h("div", { class: "kv-body history-row" }, h("div", { class: "kv-value" }, secretValue(key, entry.password), h("span", { class: "muted", text: fmtDate(entry.changedAt) })),
        h("div", { class: "kv-actions" }, revealBtn(key), iconButton("copy", "คัดลอก", () => copyText(entry.password, { label: "คัดลอกรหัสเก่าแล้ว", secret: true })),
          iconButton("restore", "ใช้รหัสนี้อีกครั้ง", async () => {
            const ok = await confirmDialog({ title: "ใช้รหัสผ่านเก่า?", message: "รหัสปัจจุบันจะถูกเก็บไว้ในประวัติ" }); if (!ok) return;
            try { await updateItem(item, { password: entry.password, passwordChangedAt: new Date().toISOString(), history: [{ password: d.password, changedAt: d.passwordChangedAt || item.updated_at }, ...d.history.filter((_, k) => k !== i)] }); rerender(); } catch (e) { err(e); }
          }))); }));
}

function renderDetail(item) {
  const d = item.data, rows = [];
  const pwKey = `${item.id}:pw`;
  if (d.type === "login") {
    if (d.username) rows.push(fieldRow("ชื่อผู้ใช้", h("span", { text: d.username }), [iconButton("copy", "คัดลอกชื่อผู้ใช้", () => copyText(d.username, { label: "คัดลอกชื่อผู้ใช้แล้ว" }))]));
    if (d.password) { const s = strength(d.password);
      rows.push(fieldRow("รหัสผ่าน", h("div", { class: "pw-block" }, secretValue(pwKey, d.password), h("div", { class: "pw-meter" }, meter(d.password), h("span", { class: "muted", text: `~${s.bits} บิต` }))),
        [revealBtn(pwKey), iconButton("copy", "คัดลอกรหัสผ่าน", () => copyText(d.password, { label: "คัดลอกรหัสผ่านแล้ว", secret: true }))])); }
    if (d.totp) rows.push(totpBlock(d.totp));
    if (d.url) rows.push(fieldRow("เว็บไซต์", h("a", { href: d.url, target: "_blank", rel: "noopener noreferrer", text: d.url }), [iconButton("external", "เปิดเว็บไซต์", () => window.open(d.url, "_blank", "noopener,noreferrer"))]));
  } else if (d.type === "card") {
    if (d.card.holder) rows.push(fieldRow("ชื่อบนบัตร", h("span", { text: d.card.holder }), [iconButton("copy", "คัดลอก", () => copyText(d.card.holder))]));
    if (d.card.number) { const k = `${item.id}:num`; rows.push(fieldRow("หมายเลขบัตร", secretValue(k, d.card.number.replace(/(.{4})/g, "$1 ").trim()), [revealBtn(k), iconButton("copy", "คัดลอก", () => copyText(d.card.number, { label: "คัดลอกหมายเลขบัตรแล้ว", secret: true }))])); }
    if (d.card.expiry) rows.push(fieldRow("หมดอายุ", h("span", { class: "mono", text: d.card.expiry })));
    if (d.card.cvv) { const k = `${item.id}:cvv`; rows.push(fieldRow("CVV", secretValue(k, d.card.cvv), [revealBtn(k), iconButton("copy", "คัดลอก", () => copyText(d.card.cvv, { label: "คัดลอก CVV แล้ว", secret: true }))])); }
  }
  if (d.notes) rows.push(fieldRow(d.type === "note" ? "เนื้อหา" : "บันทึก", h("p", { class: "notes", text: d.notes }), d.type === "note" ? [iconButton("copy", "คัดลอก", () => copyText(d.notes, { label: "คัดลอกโน้ตแล้ว", secret: true }))] : []));
  if (d.files.length) rows.push(fieldRow("ไฟล์แนบ", h("ul", { class: "file-list" }, d.files.map(f => h("li", {}, icon("note", 15), h("span", { class: "trunc", text: f.name }), h("span", { class: "muted", text: fmtSize(f.size) }),
    iconButton("download", `ดาวน์โหลด ${f.name}`, async () => {
      try {
        const { attachment } = await api.getAttachment(f.id);
        const bytes = await decryptBytes(attachment, f.id);
        const url = URL.createObjectURL(new Blob([bytes], { type: f.type || "application/octet-stream" }));
        const a = h("a", { href: url, download: f.name }); document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 3000);
      } catch (e) { err(e); }
    }))))));
  if (d.tags.length) rows.push(fieldRow("แท็ก", h("span", { class: "chips" }, d.tags.map(t => h("button", { class: "chip", type: "button", onclick: () => { state.filters.tag = t; go("/vault"); } }, icon("tag", 12), t)))));

  const trashed = !!d.deletedAt;
  return h("article", { class: "detail" },
    h("header", { class: "detail-head" },
      h("button", { class: "icon-btn detail-back", type: "button", "aria-label": "กลับไปที่รายการ", onclick: () => go(trashed ? "/trash" : "/vault") }, icon("back", 18)),
      mark(d.title || "?", "lg", hostFor(item)),
      h("div", { class: "detail-title" }, h("h2", { text: d.title || "(ไม่มีชื่อ)" }), h("p", { class: "muted detail-sub" }, platformName(item.platform_id) && h("span", { text: platformName(item.platform_id) }), h("span", { text: TYPES[d.type] }))),
      h("div", { class: "detail-actions" },
        !trashed && iconButton(d.favorite ? "star-fill" : "star", d.favorite ? "เอาออกจากรายการโปรด" : "เพิ่มในรายการโปรด", () => toggleFavorite(item).then(rerender).catch(err), d.favorite ? "fav-on" : ""),
        !trashed && iconButton("pencil", "แก้ไข", () => itemDialog(item)),
        iconButton("more", "เมนูเพิ่มเติม", (e) => itemMenu(item, e.currentTarget)))),
    trashed && h("div", { class: "banner banner-warn" }, icon("trash", 16), `อยู่ในถังขยะตั้งแต่ ${fmtDate(d.deletedAt)} จะถูกลบถาวรหลัง 30 วัน`, h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => restoreItem(item).catch(err) }, "กู้คืน")),
    h("div", { class: "kv-list" }, rows.length ? rows : h("p", { class: "muted", text: "ยังไม่มีข้อมูลในรายการนี้" })),
    d.type === "login" && d.history.length > 0 && historyBlock(item),
    h("footer", { class: "detail-foot muted" }, h("span", { text: `สร้างเมื่อ ${fmtDate(item.created_at)}` }), h("span", { text: `แก้ไขล่าสุด ${relTime(item.updated_at)}` })));
}

// ---------- page ----------
function statCards(a) {
  const score = securityScore(a);
  const issues = a.reused.size + a.weak.size + state.breached.size + a.account.length;
  const ring = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  ring.setAttribute("viewBox", "0 0 36 36"); ring.setAttribute("class", `score-ring ${score >= 80 ? "good" : score >= 55 ? "ok" : "bad"}`); ring.setAttribute("aria-hidden", "true");
  for (const cls of ["ring-bg", "ring-fg"]) { const c = document.createElementNS(ring.namespaceURI, "circle"); c.setAttribute("cx", 18); c.setAttribute("cy", 18); c.setAttribute("r", 15); c.setAttribute("class", cls); if (cls === "ring-fg") { c.setAttribute("stroke-dasharray", "94.2"); c.setAttribute("stroke-dashoffset", String(94.2 * (1 - score / 100))); c.setAttribute("transform", "rotate(-90 18 18)"); } ring.append(c); }
  const card = (cls, ...kids) => h("button", { class: `stat ${cls}`, type: "button", onclick: kids.at(-1) }, ...kids.slice(0, -1));
  return h("div", { class: "stats" },
    card("stat-score", ring, h("div", {}, h("div", { class: "stat-value", text: `${score}/100` }), h("div", { class: "stat-label", text: "คะแนนความปลอดภัย" })), () => go("/security")),
    card("", h("div", {}, h("div", { class: "stat-value", text: String(issues) }), h("div", { class: "stat-label", text: issues ? "เรื่องที่ควรแก้ไข" : "ไม่มีเรื่องค้างอยู่" })), () => go("/security")),
    card("", h("div", {}, h("div", { class: "stat-value", text: state.user.lastBackupAt ? relTime(state.user.lastBackupAt) : "ยังไม่เคย" }), h("div", { class: "stat-label", text: "สำรองข้อมูลล่าสุด" })), () => go("/settings")));
}

function onboarding() {
  if (settings.onboardDismissed) return null;
  const steps = [
    { done: state.platforms.length > 0, label: "เพิ่มแพลตฟอร์มแรก", run: () => platformDialog() },
    { done: liveItems().length > 0, label: "เพิ่มบัญชีแรก", run: () => itemDialog(null) },
    { done: !!state.user.hasRecovery, label: "สร้าง Recovery Key", run: createRecoveryKey },
    { done: !!state.user.lastBackupAt, label: "สำรองข้อมูลครั้งแรก", run: () => exportBackup().catch(err) }
  ];
  if (steps.every(s => s.done)) return null;
  return h("section", { class: "onboard" },
    h("div", { class: "onboard-head" }, h("h2", { text: "เริ่มต้นใช้งาน" }), h("button", { class: "btn btn-ghost btn-sm", type: "button", onclick: () => { setSetting("onboardDismissed", true); rerender(); } }, "ซ่อน")),
    h("ol", { class: "onboard-steps" }, steps.map(s => h("li", { class: s.done ? "done" : "" },
      h("span", { class: "step-dot" }, s.done ? icon("check", 14) : null), h("span", { text: s.label }), !s.done && h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: s.run }, "ทำเลย")))));
}

export function renderVault(root, route) {
  stopTimers();
  const trash = route.name === "trash";
  const a = analysis();
  const base = trash ? trashItems() : liveItems();
  const selected = route.id ? findItem(route.id) : null;

  const listBox = h("div", { class: `list ${settings.view === "list" ? "list-rows" : "list-cards"}`, role: "list", "aria-label": trash ? "ถังขยะ" : "รายการ" });
  const countEl = h("span", { class: "muted count" });
  const updateList = () => {
    const items = applyFilters(base);
    clear(listBox);
    countEl.textContent = `${items.length} รายการ`;
    if (!items.length) {
      listBox.append(h("div", { class: "empty" },
        h("div", { class: "empty-art" }, icon(trash ? "trash" : base.length ? "search" : "lock", 30)),
        h("h3", { text: trash ? "ถังขยะว่างเปล่า" : base.length ? "ไม่พบรายการที่ตรงกับตัวกรอง" : "Vault ของคุณยังว่างอยู่" }),
        h("p", { class: "muted", text: trash ? "รายการที่ลบจะอยู่ที่นี่ 30 วันก่อนถูกลบถาวร" : base.length ? "ลองล้างตัวกรองหรือเปลี่ยนคำค้นหา" : "เพิ่มบัญชีแรกของคุณ หรือนำเข้าจาก Bitwarden / Chrome / 1Password" }),
        !trash && !base.length && h("div", { class: "row-gap center" }, h("button", { class: "btn btn-primary", type: "button", onclick: () => itemDialog(null) }, icon("plus", 16), "เพิ่มบัญชี"), h("button", { class: "btn btn-secondary", type: "button", onclick: () => go("/settings") }, icon("upload", 16), "นำเข้าข้อมูล")),
        base.length > 0 && h("button", { class: "btn btn-secondary", type: "button", onclick: () => { state.filters = { q: "", platform: "", type: "", tag: "", fav: false }; rerender(); } }, "ล้างตัวกรอง")));
      return;
    }
    items.forEach(i => listBox.append(itemRow(i, i.id === route.id, a)));
  };

  const search = h("input", { id: "vaultSearch", class: "search", type: "search", placeholder: "ค้นหาชื่อ อีเมล แพลตฟอร์ม หรือแท็ก", "aria-label": "ค้นหา", autocomplete: "off", value: state.filters.q,
    oninput: (e) => { state.filters.q = e.target.value; updateList(); } });
  const platSel = h("select", { "aria-label": "กรองตามแพลตฟอร์ม", onchange: (e) => { state.filters.platform = e.target.value; rerender(); } },
    h("option", { value: "" }, "ทุกแพลตฟอร์ม"), state.platforms.map(p => h("option", { value: p.id, selected: p.id === state.filters.platform }, p.name)));
  const typeChips = h("div", { class: "chips", role: "group", "aria-label": "ประเภท" }, [["", "ทั้งหมด"], ...Object.entries(TYPES)].map(([k, label]) =>
    h("button", { class: `chip${state.filters.type === k ? " active" : ""}`, type: "button", "aria-pressed": String(state.filters.type === k), onclick: () => { state.filters.type = k; rerender(); } }, label)));
  const tags = allTags();
  const tagChips = !trash && tags.length ? h("div", { class: "chips", role: "group", "aria-label": "แท็ก" }, tags.slice(0, 14).map(t =>
    h("button", { class: `chip${state.filters.tag === t ? " active" : ""}`, type: "button", "aria-pressed": String(state.filters.tag === t), onclick: () => { state.filters.tag = state.filters.tag === t ? "" : t; rerender(); } }, icon("tag", 12), t))) : null;
  const viewToggle = h("div", { class: "segmented seg-icons", role: "group", "aria-label": "มุมมอง" },
    ["cards", "list"].map(v => h("button", { class: `seg-btn${settings.view === v ? " active" : ""}`, type: "button", "aria-pressed": String(settings.view === v), "aria-label": v === "cards" ? "มุมมองการ์ด" : "มุมมองรายการ", onclick: () => { setSetting("view", v); rerender(); } }, icon(v === "cards" ? "grid" : "list", 16))));

  const detail = selected && (!!selected.data.deletedAt === trash) ? renderDetail(selected)
    : h("div", { class: "detail-empty" }, icon("shield-check", 34), h("p", { class: "muted", text: base.length ? "เลือกรายการเพื่อดูรายละเอียด" : "" }));

  const page = h("section", { class: `page vault-page${selected ? " detail-open" : ""}` },
    h("header", { class: "page-head" }, h("h1", { text: trash ? "ถังขยะ" : "คลังรหัสผ่าน" }),
      h("div", { class: "row-gap" }, countEl,
        trash ? (base.length > 0 && h("button", { class: "btn btn-danger", type: "button", onclick: async () => { if (await confirmDialog({ title: "ล้างถังขยะ?", message: `ลบ ${base.length} รายการถาวร กู้คืนไม่ได้`, confirmLabel: "ล้างถังขยะ", danger: true })) { try { for (const i of [...base]) await deleteForever(i); toast("ล้างถังขยะแล้ว"); } catch (e) { err(e); } } } }, "ล้างถังขยะ"))
          : h("button", { class: "btn btn-primary needs-online", type: "button", onclick: () => itemDialog(null, { platformId: state.filters.platform }) }, icon("plus", 16), "เพิ่มรายการ"))),
    state.corrupt > 0 && h("div", { class: "banner banner-danger" }, icon("alert", 16), `${state.corrupt} รายการถอดรหัสไม่ได้ (อาจถูกแก้ไขหรือเสียหาย) ข้อมูลเดิมยังอยู่ในฐานข้อมูล ไม่ถูกลบ`),
    !trash && liveItems().length > 0 && statCards(a), !trash && onboarding(),
    h("div", { class: "filters" }, h("div", { class: "search-wrap" }, icon("search", 16), search), platSel, !trash && h("button", { class: `chip${state.filters.fav ? " active" : ""}`, type: "button", "aria-pressed": String(state.filters.fav), onclick: () => { state.filters.fav = !state.filters.fav; rerender(); } }, icon("star", 13), "รายการโปรด"), viewToggle),
    h("div", { class: "filters filters-chips" }, typeChips, tagChips),
    h("div", { class: "split" }, h("div", { class: "list-col" }, listBox), h("aside", { class: "detail-col", "aria-label": "รายละเอียด" }, detail)));
  clear(root).append(page);
  updateList();
}
export const stopVaultTimers = stopTimers;
