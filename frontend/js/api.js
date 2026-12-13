let onUnauthorized = () => {};
let readOnly = false;
export const setReadOnly = (v) => { readOnly = !!v; };
export const setUnauthorizedHandler = (fn) => { onUnauthorized = fn; };

async function request(url, { method = "GET", body, quiet401 = false } = {}) {
  if (readOnly && method !== "GET") throw new Error("โหมดออฟไลน์เป็นแบบอ่านอย่างเดียว กรุณาเชื่อมต่ออินเทอร์เน็ตแล้วโหลดหน้าใหม่");
  let res;
  try {
    res = await fetch(url, {
      method, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-MyVault-CSRF": "1" },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
  } catch {
    throw Object.assign(new Error("ไม่มีการเชื่อมต่อเครือข่าย กรุณาตรวจสอบอินเทอร์เน็ตแล้วลองใหม่"), { offline: true });
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && !quiet401) onUnauthorized();
    throw Object.assign(new Error(data.error || "เกิดข้อผิดพลาด กรุณาลองใหม่"), { status: res.status });
  }
  return data;
}
const post = (url, body = {}, o) => request(url, { method: "POST", body, ...o });
const enc = encodeURIComponent;

export const api = {
  login: (email, password) => post("/api/auth/login", { email, password }, { quiet401: true }),
  login2fa: (challenge, code) => post("/api/auth/login/2fa", { challenge, code }, { quiet401: true }),
  logout: () => post("/api/auth/logout"),
  logoutAll: () => post("/api/auth/logout-all"),
  me: () => request("/api/auth/me", { quiet401: true }),
  envelope: () => request("/api/vault/key-envelope"),
  recoveryEnvelope: () => request("/api/vault/recovery-envelope"),
  rewrap: (body) => post("/api/vault/rewrap", body),
  setRecovery: (body) => post("/api/vault/recovery", body),
  markBackup: () => post("/api/vault/backup-mark"),
  platforms: () => request("/api/platforms"),
  addPlatform: (body) => post("/api/platforms", body),
  addPlatforms: (platforms) => post("/api/platforms/bulk", { platforms }),
  updatePlatform: (id, body) => request(`/api/platforms/${enc(id)}`, { method: "PUT", body }),
  deletePlatform: (id) => request(`/api/platforms/${enc(id)}`, { method: "DELETE" }),
  items: () => request("/api/vault/items"),
  saveItem: (body) => post("/api/vault/items", body),
  saveItems: (items) => post("/api/vault/items/bulk", { items }),
  deleteItem: (id) => request(`/api/vault/items/${enc(id)}`, { method: "DELETE" }),
  sessions: () => request("/api/sessions"),
  deleteSession: (id) => request(`/api/sessions/${enc(id)}`, { method: "DELETE" }),
  activity: () => request("/api/activity"),
  changeLoginPassword: (body) => post("/api/account/change-login-password", body),
  setup2fa: (loginPassword) => post("/api/account/2fa/setup", { loginPassword }),
  enable2fa: (code) => post("/api/account/2fa/enable", { code }),
  passkeyLoginOptions: (challenge) => post("/api/auth/login/passkey/options", { challenge }, { quiet401: true }),
  passkeyLoginVerify: (body) => post("/api/auth/login/passkey/verify", body, { quiet401: true }),
  passkeys: () => request("/api/account/passkeys"),
  passkeyRegisterOptions: (loginPassword) => post("/api/account/passkeys/register/options", { loginPassword }),
  passkeyRegisterVerify: (body) => post("/api/account/passkeys/register/verify", body),
  passkeyPrf: (id, body) => post(`/api/account/passkeys/${enc(id)}/prf`, body),
  passkeyDelete: (id, loginPassword) => post(`/api/account/passkeys/${enc(id)}/delete`, { loginPassword }),
  passkeyMeta: (id) => request(`/api/account/passkeys/${enc(id)}/meta`),
  passkeyUnlockInfo: () => request("/api/account/passkeys/unlock-info"),
  apiTokens: () => request("/api/account/api-tokens"),
  createApiToken: (body) => post("/api/account/api-tokens", body),
  deleteApiToken: (id) => post(`/api/account/api-tokens/${enc(id)}/delete`),
  saveAttachment: (body) => post("/api/attachments", body),
  getAttachment: (id) => request(`/api/attachments/${enc(id)}`),
  deleteAttachment: (id) => request(`/api/attachments/${enc(id)}`, { method: "DELETE" }),
  disable2fa: (body) => post("/api/account/2fa/disable", body),
  backupCodes: (body) => post("/api/account/2fa/backup-codes", body)
};
