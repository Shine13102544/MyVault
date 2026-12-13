// Parsers for common password-manager exports. Everything stays in the browser.
export function parseCsv(text) {
  const rows = []; let row = [], field = "", q = false;
  const s = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else q = false; } else field += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") { if (c === "\r" && s[i + 1] === "\n") i++; row.push(field); field = ""; if (row.some(x => x !== "")) rows.push(row); row = []; }
    else field += c;
  }
  row.push(field); if (row.some(x => x !== "")) rows.push(row);
  return rows;
}

const pick = (obj, keys) => { for (const k of keys) if (obj[k] != null && obj[k] !== "") return String(obj[k]); return ""; };

export function hostOf(url) { try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, ""); } catch { return ""; } }

function toEntry(o) {
  const url = o.url || "";
  return {
    type: o.type || "login", title: (o.title || hostOf(url) || o.username || "ไม่มีชื่อ").trim().slice(0, 200),
    username: (o.username || "").trim(), password: o.password || "", url: url.trim(), notes: o.notes || "",
    totp: o.totp || "", tags: o.tags || [], favorite: !!o.favorite, folder: (o.folder || "").trim()
  };
}

export function parseImport(text, filename = "") {
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) return parseBitwardenJson(JSON.parse(trimmed));
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error("ไฟล์ว่างหรือไม่มีข้อมูล");
  const head = rows[0].map(h => h.trim().toLowerCase());
  const entries = rows.slice(1).map(r => { const o = {}; head.forEach((h, i) => { o[h] = r[i] ?? ""; }); return o; });
  const isBitwarden = head.includes("login_uri") || head.includes("login_username");
  const out = entries.map(o => {
    if (isBitwarden) {
      const t = pick(o, ["type"]);
      return toEntry({
        type: t === "note" ? "note" : t === "card" ? "note" : "login", title: pick(o, ["name"]), url: pick(o, ["login_uri"]).split("\n")[0],
        username: pick(o, ["login_username"]), password: pick(o, ["login_password"]), notes: pick(o, ["notes"]), totp: pick(o, ["login_totp"]),
        favorite: pick(o, ["favorite"]) === "1", folder: pick(o, ["folder"])
      });
    }
    return toEntry({
      title: pick(o, ["title", "name", "account"]), url: pick(o, ["url", "website", "login_uri", "web site", "site"]),
      username: pick(o, ["username", "login", "login_username", "email", "user"]), password: pick(o, ["password", "login_password", "pass"]),
      notes: pick(o, ["notes", "note", "extra", "comments"]), totp: pick(o, ["otpauth", "totp", "login_totp", "otp"]),
      folder: pick(o, ["folder", "group", "grouping", "vault"])
    });
  }).filter(e => e.password || e.username || e.notes);
  if (!out.length) throw new Error(`ไม่พบรายการที่นำเข้าได้ใน ${filename || "ไฟล์"} (รองรับ Bitwarden, Chrome/Edge, 1Password, LastPass และ CSV ทั่วไป)`);
  return out;
}

function parseBitwardenJson(j) {
  if (j.encrypted) throw new Error("ไฟล์ Bitwarden นี้ถูกเข้ารหัสไว้ กรุณา export แบบไม่เข้ารหัส (.json)");
  const folders = Object.fromEntries((j.folders || []).map(f => [f.id, f.name]));
  return (j.items || []).filter(i => i.type === 1 || i.type === 2).map(i => toEntry({
    type: i.type === 2 ? "note" : "login", title: i.name, notes: i.notes || "", favorite: i.favorite, folder: folders[i.folderId] || "",
    url: i.login?.uris?.[0]?.uri || "", username: i.login?.username || "", password: i.login?.password || "", totp: i.login?.totp || ""
  }));
}
