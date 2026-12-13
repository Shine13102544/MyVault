// Item, platform, generator, command palette and help dialogs.
import { h, openDialog, formDialog, toast, meter, capsHint, iconButton, mark } from "./ui.js";
export const fmtSize = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(2)} MB`);
import { icon } from "./icons.js";
import { api } from "./api.js";
import { state, settings, TYPES, normalize, newItem, updateItem, persistItem, platformName, copyText, rerender, go, bus, liveItems, applyFilters } from "./store.js";
import { generate, generatorEntropy, DEFAULT_OPTIONS, strength } from "./generator.js";
import { normalizeTotpInput } from "./totp.js";
import { encryptBytes } from "./crypto.js";

export const isAllowedUrl = (v) => {
  try {
    const u = new URL(v);
    if (u.protocol === "https:") return true;
    if (u.protocol !== "http:") return false;
    const host = u.hostname;
    return host === "localhost" || host.endsWith(".local") || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.)/.test(host);
  } catch { return false; }
};
export const URL_ERROR = "ลิงก์ต้องขึ้นต้นด้วย https:// (http:// ใช้ได้เฉพาะ localhost หรือเครือข่ายภายใน)";

// ---------- generator ----------
export function generatorPanel({ onUse } = {}) {
  const o = { ...DEFAULT_OPTIONS };
  const out = h("output", { class: "gen-output", "aria-live": "polite" });
  const metaHolder = h("div", { class: "gen-meta" });
  const lengthLabel = h("span", { class: "range-value" });
  const wordsLabel = h("span", { class: "range-value" });
  let current = "";

  const refresh = () => {
    current = generate(o);
    out.textContent = current;
    lengthLabel.textContent = String(o.length); wordsLabel.textContent = String(o.words);
    metaHolder.replaceChildren(meter(current), h("span", { class: "muted", text: `ความสุ่มประมาณ ${generatorEntropy(o)} บิต` }));
  };
  const check = (key, label) => h("label", { class: "check-row" },
    h("input", { type: "checkbox", checked: o[key], onchange: (e) => { o[key] = e.target.checked; if (!o.upper && !o.lower && !o.digits && !o.symbols) { o.lower = true; e.target.checked = key === "lower"; } refresh(); } }),
    h("span", { text: label }));
  const range = (key, min, max, labelEl) => h("input", { type: "range", min, max, value: o[key], oninput: (e) => { o[key] = Number(e.target.value); refresh(); }, "aria-label": key });

  const pwControls = h("div", { class: "gen-controls" },
    h("div", { class: "range-row" }, h("span", { text: "ความยาว" }), range("length", 8, 64), lengthLabel),
    h("div", { class: "check-grid" }, check("upper", "A–Z"), check("lower", "a–z"), check("digits", "0–9"), check("symbols", "สัญลักษณ์"), check("avoidAmbiguous", "ไม่ใช้ตัวที่คล้ายกัน (0/O, 1/l)")));
  const phraseControls = h("div", { class: "gen-controls hidden" },
    h("div", { class: "range-row" }, h("span", { text: "จำนวนคำ" }), range("words", 3, 10), wordsLabel));
  const seg = (mode, label) => h("button", { type: "button", class: `seg-btn${o.mode === mode ? " active" : ""}`, "aria-pressed": String(o.mode === mode), dataset: { mode }, onclick: () => {
    o.mode = mode;
    root.querySelectorAll(".seg-btn").forEach(b => { const on = b.dataset.mode === mode; b.classList.toggle("active", on); b.setAttribute("aria-pressed", String(on)); });
    pwControls.classList.toggle("hidden", mode !== "password"); phraseControls.classList.toggle("hidden", mode !== "passphrase"); refresh();
  } }, label);

  const root = h("div", { class: "gen-panel" },
    h("div", { class: "segmented", role: "group", "aria-label": "รูปแบบ" }, seg("password", "รหัสผ่านสุ่ม"), seg("passphrase", "วลีผ่าน")),
    out, metaHolder, pwControls, phraseControls,
    h("div", { class: "gen-actions" },
      h("button", { class: "btn btn-secondary", type: "button", onclick: refresh }, icon("refresh", 16), "สร้างใหม่"),
      h("button", { class: "btn btn-secondary", type: "button", onclick: () => copyText(current, { label: "คัดลอกรหัสแล้ว", secret: true }) }, icon("copy", 16), "คัดลอก"),
      onUse && h("button", { class: "btn btn-primary", type: "button", onclick: () => onUse(current) }, icon("check", 16), "ใช้รหัสนี้")));
  refresh();
  return root;
}

// ---------- platform dialog ----------
export function platformDialog(platform) {
  return formDialog({
    title: platform ? "แก้ไขแพลตฟอร์ม" : "เพิ่มแพลตฟอร์ม",
    description: "แพลตฟอร์มคือหมวดของบริการ เช่น Google, ธนาคาร หรือ GitHub",
    fields: [
      { name: "name", label: "ชื่อแพลตฟอร์ม", value: platform?.name || "" },
      { name: "websiteUrl", label: "เว็บไซต์ (ไม่บังคับ)", type: "url", required: false, value: platform?.website_url || "", placeholder: "https://" }
    ],
    submitLabel: platform ? "บันทึกการแก้ไข" : "เพิ่มแพลตฟอร์ม",
    async onSubmit(v) {
      const name = v.name.trim(), websiteUrl = v.websiteUrl.trim();
      if (!name || name.length > 80) throw new Error("ชื่อแพลตฟอร์มต้องมี 1–80 ตัวอักษร");
      if (websiteUrl && !isAllowedUrl(websiteUrl)) throw new Error(URL_ERROR);
      if (platform) await api.updatePlatform(platform.id, { name, websiteUrl, iconKey: platform.icon_key || "globe" });
      else await api.addPlatform({ name, websiteUrl });
      state.platforms = (await api.platforms()).platforms;
      rerender();
      toast(platform ? "บันทึกแล้ว" : "เพิ่มแพลตฟอร์มแล้ว", { kind: "success" });
    }
  });
}

// ---------- item dialog ----------
export function itemDialog(item, { type = "login", platformId = "" } = {}) {
  const d = item ? item.data : null;
  let kind = d?.type || type;
  const f = {}; // field elements by name
  const field = (name, label, props = {}, hint) => {
    const id = `if-${name}`;
    const el = props.tag === "textarea" ? h("textarea", { id, rows: props.rows || 3, spellcheck: "false", value: props.value || "" })
      : h("input", { id, type: props.type || "text", autocomplete: props.autocomplete || "off", spellcheck: "false", autocapitalize: "off", inputmode: props.inputmode, placeholder: props.placeholder, maxlength: props.maxlength, value: props.value || "" });
    if (props.tag === "textarea") el.value = props.value || "";
    f[name] = el;
    return h("div", { class: `field${props.class ? " " + props.class : ""}` }, h("label", { for: id, text: label }), props.wrap ? props.wrap(el) : el, hint && h("p", { class: "field-hint", text: hint }));
  };
  const error = h("div", { class: "form-error hidden", role: "alert" });

  // platform select (with inline "new platform")
  const platSel = h("select", { id: "if-platform" },
    h("option", { value: "" }, "ไม่ระบุแพลตฟอร์ม"),
    state.platforms.map(p => h("option", { value: p.id }, p.name)),
    h("option", { value: "__new__" }, "＋ สร้างแพลตฟอร์มใหม่…"));
  platSel.value = item?.platform_id || platformId || "";
  const newPlat = h("input", { id: "if-newplatform", class: "hidden", placeholder: "ชื่อแพลตฟอร์มใหม่", maxlength: 80, autocomplete: "off" });
  platSel.addEventListener("change", () => { newPlat.classList.toggle("hidden", platSel.value !== "__new__"); if (platSel.value === "__new__") newPlat.focus(); });

  // password field with reveal + generator
  const strengthHolder = h("div", { class: "meter-holder" });
  const genHolder = h("div", { class: "gen-inline hidden" });
  const pwInput = h("input", { id: "if-password", type: "password", autocomplete: "new-password", spellcheck: "false", value: d?.password || "" });
  f.password = pwInput;
  const showStrength = () => { const s = strength(pwInput.value); strengthHolder.replaceChildren(...[meter(pwInput.value), s.hints[0] && pwInput.value ? h("span", { class: "muted", text: s.hints[0] }) : null].filter(Boolean)); };
  pwInput.addEventListener("input", showStrength); showStrength();
  const toggleBtn = iconButton("eye", "แสดง/ซ่อนรหัสผ่าน", () => { const hid = pwInput.type === "password"; pwInput.type = hid ? "text" : "password"; toggleBtn.replaceChildren(icon(hid ? "eye-off" : "eye", 17)); });
  const genBtn = iconButton("dice", "สร้างรหัสผ่านสุ่ม", () => {
    if (!genHolder.classList.toggle("hidden")) genHolder.replaceChildren(generatorPanel({ onUse: (pw) => { pwInput.value = pw; pwInput.type = "text"; showStrength(); genHolder.classList.add("hidden"); } }));
  });
  const passwordRow = h("div", { class: "field" }, h("label", { for: "if-password", text: "รหัสผ่าน" }),
    h("div", { class: "input-group" }, pwInput, toggleBtn, genBtn), capsHint(pwInput), strengthHolder, genHolder);

  const groups = {
    login: [
      field("username", "อีเมล / ชื่อผู้ใช้", { value: d?.username, autocomplete: "off", maxlength: 254 }),
      passwordRow,
      field("url", "เว็บไซต์", { value: d?.url, type: "text", placeholder: "https://", maxlength: 2048 }),
      field("totp", "รหัส 2FA (TOTP secret หรือลิงก์ otpauth://)", { value: d?.totp }, "ใช้แสดงรหัส 6 หลักที่เปลี่ยนทุก 30 วินาที เก็บเข้ารหัสไว้ใน Vault")
    ],
    note: [],
    card: [
      field("holder", "ชื่อบนบัตร", { value: d?.card.holder }),
      field("number", "หมายเลขบัตร", { value: d?.card.number, inputmode: "numeric", maxlength: 25 }),
      h("div", { class: "field-row" }, field("expiry", "หมดอายุ (MM/YY)", { value: d?.card.expiry, placeholder: "MM/YY", maxlength: 7 }), field("cvv", "CVV", { value: d?.card.cvv, inputmode: "numeric", maxlength: 4, type: "password" }))
    ]
  };
  const groupEls = Object.fromEntries(Object.entries(groups).map(([k, v]) => [k, h("div", { class: `stack-sm${k === kind ? "" : " hidden"}` }, v)]));

  const typeSeg = h("div", { class: "segmented", role: "group", "aria-label": "ประเภท" }, Object.entries(TYPES).map(([k, label]) =>
    h("button", { type: "button", class: `seg-btn${k === kind ? " active" : ""}`, dataset: { kind: k }, "aria-pressed": String(k === kind), disabled: !!item, onclick: () => {
      kind = k;
      typeSeg.querySelectorAll(".seg-btn").forEach(b => { b.classList.toggle("active", b.dataset.kind === k); b.setAttribute("aria-pressed", String(b.dataset.kind === k)); });
      Object.entries(groupEls).forEach(([g, el]) => el.classList.toggle("hidden", g !== k));
    } }, icon(k === "login" ? "key" : k === "note" ? "note" : "card", 15), label)));

  // attachments: existing files can be removed, new ones (<= 1 MB each) are encrypted in the browser on save
  let keptFiles = [...(d?.files || [])]; const removedFiles = []; const newFiles = [];
  const fileList = h("ul", { class: "file-list" });
  const paintFiles = () => fileList.replaceChildren(...[...keptFiles.map(f => ({ f, kept: true })), ...newFiles.map(f => ({ f: { name: f.name, size: f.size }, fresh: f }))].map(({ f, kept, fresh }) =>
    h("li", {}, icon("note", 15), h("span", { class: "trunc", text: f.name }), h("span", { class: "muted", text: fmtSize(f.size) }),
      iconButton("x", "เอาไฟล์ออก", () => { if (kept) { keptFiles = keptFiles.filter(x => x.id !== f.id); removedFiles.push(f.id); } else newFiles.splice(newFiles.indexOf(fresh), 1); paintFiles(); }))));
  const fileInput = h("input", { id: "if-files", type: "file", multiple: true, class: "hidden", onchange: (e) => {
    for (const file of e.target.files) {
      if (file.size > 1_048_576) { error.textContent = `"${file.name}" ใหญ่เกิน 1 MB`; error.classList.remove("hidden"); continue; }
      if (keptFiles.length + newFiles.length >= 8) { error.textContent = "แนบได้สูงสุด 8 ไฟล์ต่อรายการ"; error.classList.remove("hidden"); break; }
      newFiles.push(file);
    }
    e.target.value = ""; paintFiles();
  } });
  paintFiles();
  const filesField = h("div", { class: "field" }, h("label", { text: "ไฟล์แนบ (เข้ารหัส ไม่เกิน 1 MB ต่อไฟล์)" }), fileList,
    h("button", { class: "btn btn-secondary btn-sm", type: "button", onclick: () => fileInput.click() }, icon("upload", 15), "เลือกไฟล์"), fileInput);

  const titleField = field("title", "ชื่อรายการ", { value: d?.title, maxlength: 200 });
  const tagsField = field("tags", "แท็ก (คั่นด้วยคอมมา)", { value: d?.tags.join(", "), placeholder: "ทำงาน, การเงิน" });
  const notesField = field("notes", kind === "note" ? "เนื้อหาโน้ต" : "บันทึกเพิ่มเติม", { tag: "textarea", value: d?.notes, rows: 4 });
  const saveBtn = h("button", { class: "btn btn-primary", type: "submit" }, item ? "บันทึกการแก้ไข" : "เพิ่มรายการ");

  const form = h("form", { class: "stack-sm", autocomplete: "off" },
    !item && typeSeg,
    h("div", { class: "field" }, h("label", { for: "if-platform", text: "แพลตฟอร์ม" }), platSel, newPlat),
    titleField, groupEls.login, groupEls.note, groupEls.card, tagsField, notesField, filesField, error,
    h("div", { class: "modal-actions" }, h("button", { class: "btn btn-secondary", type: "button", onclick: () => handle.close() }, "ยกเลิก"), saveBtn));

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    error.classList.add("hidden"); saveBtn.disabled = true; saveBtn.textContent = "กำลังบันทึก…";
    try {
      const title = f.title.value.trim();
      if (!title) throw new Error("กรุณากรอกชื่อรายการ");
      const patch = { type: kind, title, notes: f.notes.value, tags: [...new Set(f.tags.value.split(",").map(t => t.trim()).filter(Boolean))].slice(0, 12) };
      if (kind === "login") {
        patch.username = f.username.value.trim(); patch.password = f.password.value; patch.url = f.url.value.trim();
        if (patch.url && !isAllowedUrl(patch.url)) throw new Error(URL_ERROR);
        try { patch.totp = normalizeTotpInput(f.totp.value); } catch (err) { throw new Error(`รหัส 2FA ไม่ถูกต้อง: ${err.message}`); }
        const now = new Date().toISOString();
        if (item && d.password && patch.password !== d.password) {
          patch.history = [{ password: d.password, changedAt: d.passwordChangedAt || item.updated_at }, ...d.history].slice(0, 10);
          patch.passwordChangedAt = now;
        } else if (!item || !d?.passwordChangedAt) patch.passwordChangedAt = now;
      } else if (kind === "card") {
        patch.card = { holder: f.holder.value.trim(), number: f.number.value.replace(/\s/g, ""), expiry: f.expiry.value.trim(), cvv: f.cvv.value.trim() };
      }
      let pid = platSel.value;
      if (pid === "__new__") {
        const name = newPlat.value.trim();
        if (!name) throw new Error("กรุณากรอกชื่อแพลตฟอร์มใหม่");
        pid = (await api.addPlatform({ name })).platform.id;
        state.platforms = (await api.platforms()).platforms;
      }
      // Files: upload new ones after the item exists on the server; store only metadata inside the encrypted payload.
      const uploaded = [];
      const target = item || newItem({ ...patch }, pid);
      for (const file of newFiles) {
        const id = crypto.randomUUID();
        uploaded.push({ id, name: file.name.slice(0, 200), size: file.size, type: file.type || "application/octet-stream", bytes: new Uint8Array(await file.arrayBuffer()) });
      }
      patch.files = [...keptFiles, ...uploaded.map(({ id, name, size, type }) => ({ id, name, size, type }))];
      if (item) await updateItem(item, patch, pid);
      else { target.data = normalize({ ...patch }); await persistItem(target); }
      for (const f of uploaded) { const e = await encryptBytes(f.bytes, f.id); await api.saveAttachment({ id: f.id, itemId: target.id, encryptedBlob: e.encryptedBlob, iv: e.iv, size: f.size }); }
      for (const id of removedFiles) await api.deleteAttachment(id).catch(() => {});
      handle.close(); rerender();
      toast(item ? "บันทึกการแก้ไขแล้ว" : "เพิ่มรายการแล้ว", { kind: "success" });
    } catch (err) {
      error.textContent = err.message; error.classList.remove("hidden");
      saveBtn.disabled = false; saveBtn.textContent = item ? "บันทึกการแก้ไข" : "เพิ่มรายการ";
    }
  });
  const handle = openDialog({ title: item ? "แก้ไขรายการ" : "เพิ่มรายการ", body: form, wide: true });
  f.title.focus();
  return handle;
}

// ---------- command palette ----------
export function openPalette(actions) {
  const input = h("input", { class: "palette-input", type: "search", placeholder: "ค้นหารายการ หรือพิมพ์คำสั่ง…", "aria-label": "ค้นหาและสั่งงาน", autocomplete: "off", spellcheck: "false" });
  const list = h("div", { class: "palette-list", role: "listbox" });
  let results = [], active = 0;

  const commands = () => [
    { label: "เพิ่มบัญชีใหม่", icon: "plus", run: actions.newItem },
    { label: "สร้างรหัสผ่านสุ่ม", icon: "dice", run: () => go("/generator") },
    { label: "ตรวจสอบความปลอดภัย", icon: "shield-check", run: () => go("/security") },
    { label: "แพลตฟอร์ม", icon: "folder", run: () => go("/platforms") },
    { label: "ถังขยะ", icon: "trash", run: () => go("/trash") },
    { label: "ตั้งค่าและสำรองข้อมูล", icon: "sliders", run: () => go("/settings") },
    { label: "สลับธีม", icon: "sun", run: actions.toggleTheme },
    { label: "ล็อก Vault", icon: "lock", run: () => bus.emit("lock") }
  ];
  const build = () => {
    const q = input.value.trim().toLowerCase();
    const items = applyFilters(liveItems().filter(() => true)).filter(i => !q || `${i.data.title} ${i.data.username} ${platformName(i.platform_id)} ${i.data.tags.join(" ")}`.toLowerCase().includes(q)).slice(0, q ? 8 : 5)
      .map(i => ({ kind: "item", item: i, label: i.data.title, sub: i.data.username || platformName(i.platform_id) }));
    const cmds = commands().filter(c => !q || c.label.toLowerCase().includes(q)).map(c => ({ kind: "cmd", ...c }));
    results = [...items, ...cmds]; active = Math.min(active, Math.max(0, results.length - 1));
    list.replaceChildren(...(results.length ? results.map((r, i) => h("button", { type: "button", role: "option", "aria-selected": String(i === active), class: `palette-row${i === active ? " active" : ""}`, onmousemove: () => { active = i; paint(); }, onclick: () => run(r, {}) },
      r.kind === "item" ? mark(r.item.data.title, "sm") : h("span", { class: "palette-ico" }, icon(r.icon, 16)),
      h("span", { class: "palette-text" }, h("span", { text: r.label }), r.sub && h("span", { class: "muted", text: r.sub })),
      r.kind === "item" && h("span", { class: "palette-hint muted", text: "Shift+Enter คัดลอกรหัส" }))) : [h("p", { class: "muted palette-empty", text: "ไม่พบรายการ" })]));
  };
  const paint = () => list.querySelectorAll(".palette-row").forEach((el, i) => { el.classList.toggle("active", i === active); el.setAttribute("aria-selected", String(i === active)); if (i === active) el.scrollIntoView({ block: "nearest" }); });
  const run = (r, mod) => {
    handle.close();
    if (r.kind === "cmd") return r.run();
    if (mod.shift && r.item.data.password) return copyText(r.item.data.password, { label: "คัดลอกรหัสผ่านแล้ว", secret: true });
    if (mod.alt) return copyText(r.item.data.username, { label: "คัดลอกชื่อผู้ใช้แล้ว" });
    go(`/vault/${r.item.id}`);
  };
  input.addEventListener("input", () => { active = 0; build(); });
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); active = (active + 1) % Math.max(1, results.length); paint(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); active = (active - 1 + results.length) % Math.max(1, results.length); paint(); }
    else if (e.key === "Enter" && results[active]) { e.preventDefault(); run(results[active], { shift: e.shiftKey, alt: e.altKey }); }
  });
  const handle = openDialog({ title: "ค้นหาและสั่งงาน", body: h("div", { class: "palette" }, input, list), closable: true });
  handle.dialog.classList.add("palette-dialog");
  build(); input.focus();
}

export function openHelp() {
  const rows = [["Ctrl/⌘ + K", "เปิดการค้นหาและคำสั่ง"], ["/", "โฟกัสช่องค้นหา"], ["N", "เพิ่มรายการใหม่"], ["Ctrl/⌘ + Shift + L", "ล็อก Vault ทันที"], ["?", "แสดงคีย์ลัดนี้"], ["Esc", "ปิดหน้าต่างหรือเมนู"],
    ["Shift + Enter (ในการค้นหา)", "คัดลอกรหัสผ่านของรายการที่เลือก"], ["Alt + Enter (ในการค้นหา)", "คัดลอกชื่อผู้ใช้"]];
  openDialog({ title: "คีย์ลัด", body: h("dl", { class: "shortcuts" }, rows.map(([k, v]) => [h("dt", {}, h("kbd", { text: k })), h("dd", { text: v })])), actions: [{ label: "ปิด", kind: "primary" }] });
}
