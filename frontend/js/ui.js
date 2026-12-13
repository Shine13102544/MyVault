// Small DOM toolkit: element builder, toasts, dialogs, menus. No innerHTML anywhere, so no injection path.
import { icon } from "./icons.js";
import { strength } from "./generator.js";

export const $ = (id) => document.getElementById(id);

export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (["value", "checked", "disabled", "selected", "indeterminate"].includes(k)) el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  const add = (c) => {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) c.forEach(add);
    else el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  };
  children.forEach(add);
  return el;
}
export const clear = (el) => { el.replaceChildren(); return el; };

const fmt = new Intl.DateTimeFormat("th-TH", { dateStyle: "medium", timeStyle: "short" });
export const fmtDate = (iso) => (iso ? fmt.format(new Date(iso)) : "—");
export function relTime(iso) {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "เมื่อสักครู่";
  if (s < 3600) return `${Math.floor(s / 60)} นาทีที่แล้ว`;
  if (s < 86400) return `${Math.floor(s / 3600)} ชั่วโมงที่แล้ว`;
  if (s < 86400 * 30) return `${Math.floor(s / 86400)} วันที่แล้ว`;
  return fmtDate(iso);
}

// ---------- toasts ----------
export function toast(message, { kind = "info", action, timeout } = {}) {
  const box = $("toasts");
  const el = h("div", { class: `toast toast-${kind}`, role: kind === "error" ? "alert" : "status" },
    icon(kind === "error" ? "alert" : kind === "success" ? "check" : "info", 16),
    h("span", { class: "toast-msg", text: message }),
    action && h("button", { class: "toast-action", type: "button", text: action.label, onclick: () => { action.run(); remove(); } }),
    h("button", { class: "toast-close", type: "button", "aria-label": "ปิด", onclick: () => remove() }, icon("x", 14)));
  const remove = () => { clearTimeout(timer); el.classList.add("leaving"); setTimeout(() => el.remove(), 180); };
  const timer = setTimeout(remove, timeout ?? (action ? 7000 : kind === "error" ? 6000 : 3500));
  box.append(el);
  while (box.children.length > 4) box.firstChild.remove();
  return remove;
}

// ---------- dialogs ----------
export function openDialog({ title, body, actions = [], wide = false, onClose, closable = true, description }) {
  const dlg = h("dialog", { class: `modal${wide ? " modal-wide" : ""}`, "aria-labelledby": "dlgTitle" });
  const close = (result) => { if (dlg.open) dlg.close(); return result; };
  const footer = actions.length ? h("div", { class: "modal-actions" }, actions.map(a =>
    h("button", { type: "button", class: `btn btn-${a.kind || "secondary"}`, disabled: a.disabled, onclick: async (e) => { if (a.onClick) { await a.onClick(e, close); } else close(); } }, a.label))) : null;
  dlg.append(h("div", { class: "modal-card" },
    h("div", { class: "modal-head" },
      h("h2", { id: "dlgTitle", text: title }),
      closable && h("button", { class: "icon-btn", type: "button", "aria-label": "ปิด", onclick: () => close() }, icon("x", 18))),
    description && h("p", { class: "muted modal-desc", text: description }),
    h("div", { class: "modal-body" }, body), footer));
  dlg.addEventListener("close", () => { dlg.remove(); onClose?.(); });
  dlg.addEventListener("cancel", (e) => { if (!closable) e.preventDefault(); });
  if (closable) dlg.addEventListener("mousedown", (e) => { if (e.target === dlg) close(); });
  document.body.append(dlg);
  dlg.showModal();
  return { dialog: dlg, close };
}

export function confirmDialog({ title, message, confirmLabel = "ยืนยัน", danger = false }) {
  return new Promise(resolve => {
    let answered = false;
    const done = (v) => { answered = true; resolve(v); };
    openDialog({
      title, body: h("p", { class: "dialog-message", text: message }),
      actions: [
        { label: "ยกเลิก", onClick: (_e, close) => { done(false); close(); } },
        { label: confirmLabel, kind: danger ? "danger" : "primary", onClick: (_e, close) => { done(true); close(); } }
      ],
      onClose: () => { if (!answered) resolve(false); }
    });
  });
}

export function meter(pw) {
  const s = strength(pw);
  return h("div", { class: "meter", dataset: { score: pw ? s.score : "none" } },
    h("div", { class: "meter-bar" }, [0, 1, 2, 3].map(i => h("span", { class: i < s.score || (s.score === 4) ? "on" : "" }))),
    h("span", { class: "meter-label", text: pw ? `${s.label}` : "" }));
}

export function capsHint(input) {
  const hint = h("div", { class: "caps-hint hidden", role: "status" }, icon("caps", 14), "Caps Lock เปิดอยู่");
  const check = (e) => hint.classList.toggle("hidden", !(e.getModifierState && e.getModifierState("CapsLock")));
  input.addEventListener("keyup", check); input.addEventListener("keydown", check);
  input.addEventListener("blur", () => hint.classList.add("hidden"));
  return hint;
}

/**
 * Generic form dialog. fields: [{name,label,type,autocomplete,hint,required,minLength,meter,options,value}]
 * onSubmit(values) may throw an Error: its message is shown inline and the dialog stays open.
 */
export function formDialog({ title, description, fields, submitLabel = "บันทึก", danger = false, busyLabel = "กำลังดำเนินการ…", onSubmit, extra }) {
  const error = h("div", { class: "form-error hidden", role: "alert" });
  const inputs = {};
  const rows = fields.map(f => {
    const id = `ff-${f.name}`;
    let input;
    if (f.type === "select") input = h("select", { id, name: f.name }, f.options.map(o => h("option", { value: o.value, selected: o.value === f.value }, o.label)));
    else if (f.type === "checkbox") input = h("input", { id, name: f.name, type: "checkbox", checked: !!f.value });
    else input = h("input", {
      id, name: f.name, type: f.type || "text", autocomplete: f.autocomplete || "off", required: f.required !== false, minlength: f.minLength,
      inputmode: f.inputmode, placeholder: f.placeholder, value: f.value || "", spellcheck: "false", autocapitalize: "off"
    });
    inputs[f.name] = input;
    const meterHolder = f.meter ? h("div", { class: "meter-holder" }, meter("")) : null;
    if (meterHolder) input.addEventListener("input", () => meterHolder.replaceChildren(meter(input.value)));
    if (f.type === "checkbox") return h("label", { class: "check-row", for: id }, input, h("span", { text: f.label }));
    return h("div", { class: "field" },
      h("label", { for: id, text: f.label }), input, f.type === "password" && capsHint(input), meterHolder,
      f.hint && h("p", { class: "field-hint", text: f.hint }));
  });
  const submit = h("button", { class: `btn btn-${danger ? "danger" : "primary"}`, type: "submit", text: submitLabel });
  let handle;
  const form = h("form", { class: "stack", novalidate: false }, rows, extra, error,
    h("div", { class: "modal-actions" },
      h("button", { class: "btn btn-secondary", type: "button", onclick: () => handle.close(), text: "ยกเลิก" }), submit));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.classList.add("hidden"); submit.disabled = true; submit.textContent = busyLabel;
    const values = {};
    for (const f of fields) values[f.name] = f.type === "checkbox" ? inputs[f.name].checked : inputs[f.name].value;
    try { await onSubmit(values, handle); handle.close(); }
    catch (err) { error.textContent = err.message || "เกิดข้อผิดพลาด"; error.classList.remove("hidden"); submit.disabled = false; submit.textContent = submitLabel; }
  });
  handle = openDialog({ title, description, body: form });
  form.querySelector("input,select")?.focus(); // synchronous: a delayed focus can steal typing from the user
  return handle;
}

// ---------- popover menu ----------
export function popover(anchor, entries) {
  document.querySelectorAll(".popover").forEach(p => p.remove());
  const menu = h("div", { class: "popover", role: "menu" }, entries.map(e => e === "sep" ? h("hr") :
    h("button", { class: `popover-item${e.danger ? " danger" : ""}`, type: "button", role: "menuitem", onclick: () => { cleanup(); e.onClick(); } }, icon(e.icon || "chevron", 16), e.label)));
  document.body.append(menu);
  const r = anchor.getBoundingClientRect();
  const mw = menu.offsetWidth, mh = menu.offsetHeight;
  menu.style.left = `${Math.max(8, Math.min(window.innerWidth - mw - 8, r.right - mw))}px`;
  menu.style.top = `${r.bottom + mh + 12 > window.innerHeight ? Math.max(8, r.top - mh - 6) : r.bottom + 6}px`;
  const onDoc = (ev) => { if (!menu.contains(ev.target)) cleanup(); };
  const onKey = (ev) => { if (ev.key === "Escape") { cleanup(); anchor.focus(); } };
  function cleanup() { menu.remove(); document.removeEventListener("mousedown", onDoc, true); document.removeEventListener("keydown", onKey, true); }
  setTimeout(() => { document.addEventListener("mousedown", onDoc, true); document.addEventListener("keydown", onKey, true); }, 0);
  menu.querySelector("button")?.focus();
}

export function iconButton(name, label, onclick, extra = "") {
  return h("button", { class: `icon-btn ${extra}`.trim(), type: "button", "aria-label": label, title: label, onclick }, icon(name, 17));
}
export const prefs = { favicons: false };
/** Letter avatar with a hue derived from the name; shows the site's icon on top when the user enabled logos. */
export function mark(name, size = "md", host = "") {
  let hash = 0; for (const c of name || "?") hash = (hash * 31 + c.codePointAt(0)) >>> 0;
  const el = h("span", { class: `mark mark-${size} hue-${hash % 12}`, "aria-hidden": "true" }, h("span", { class: "mark-letter", text: (name || "?").trim().slice(0, 1).toUpperCase() }));
  if (prefs.favicons && host) {
    const img = h("img", { class: "mark-img", alt: "", loading: "lazy", decoding: "async", referrerpolicy: "no-referrer", src: `/api/favicon?host=${encodeURIComponent(host)}` });
    img.addEventListener("load", () => el.classList.add("has-icon"));
    img.addEventListener("error", () => img.remove());
    el.append(img);
  }
  return el;
}
