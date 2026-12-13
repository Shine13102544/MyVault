// Thin wrappers around navigator.credentials. Server verification is done by @simplewebauthn/server.
const b64uToBuf = (s) => { const b = s.replace(/-/g, "+").replace(/_/g, "/"); const bin = atob(b + "=".repeat((4 - (b.length % 4)) % 4)); return Uint8Array.from(bin, c => c.charCodeAt(0)).buffer; };
const bufToB64u = (buf) => { let bin = ""; for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b); return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };

export const webauthnSupported = () => !!(window.PublicKeyCredential && navigator.credentials);

function friendly(err) {
  if (err?.name === "NotAllowedError") return new Error("ยกเลิกหรือหมดเวลา ไม่ได้ยืนยัน Passkey");
  if (err?.name === "InvalidStateError") return new Error("Passkey นี้ลงทะเบียนไว้แล้วบนอุปกรณ์นี้");
  if (err?.name === "SecurityError") return new Error("Passkey ใช้ได้เฉพาะบน HTTPS หรือ localhost");
  return err instanceof Error ? err : new Error("Passkey ใช้งานไม่ได้");
}

export async function createPasskey(options) {
  const pk = {
    ...options, challenge: b64uToBuf(options.challenge), user: { ...options.user, id: b64uToBuf(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map(c => ({ ...c, id: b64uToBuf(c.id) })),
    extensions: { ...(options.extensions || {}), prf: {} }
  };
  let cred;
  try { cred = await navigator.credentials.create({ publicKey: pk }); } catch (e) { throw friendly(e); }
  const r = cred.response;
  return {
    id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, authenticatorAttachment: cred.authenticatorAttachment || undefined,
    clientExtensionResults: {}, response: { clientDataJSON: bufToB64u(r.clientDataJSON), attestationObject: bufToB64u(r.attestationObject), transports: r.getTransports?.() || [] }
  };
}

/** Returns { response, prf } where prf is the 32-byte PRF output when `prf.salt` was supplied and supported. */
export async function getPasskey(options, { prf } = {}) {
  const pk = { ...options, challenge: b64uToBuf(options.challenge), allowCredentials: (options.allowCredentials || []).map(c => ({ ...c, id: b64uToBuf(c.id) })) };
  if (prf?.salt) pk.extensions = { prf: { eval: { first: b64uToBuf(prf.salt) } } };
  if (prf?.byCredential) pk.extensions = { prf: { evalByCredential: Object.fromEntries(Object.entries(prf.byCredential).map(([id, salt]) => [id, { first: b64uToBuf(salt) }])) } };
  let cred;
  try { cred = await navigator.credentials.get({ publicKey: pk }); } catch (e) { throw friendly(e); }
  const r = cred.response, ext = cred.getClientExtensionResults?.() || {};
  const first = ext.prf?.results?.first;
  return {
    prf: first ? new Uint8Array(first) : null,
    response: {
      id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type, clientExtensionResults: {}, authenticatorAttachment: cred.authenticatorAttachment || undefined,
      response: { clientDataJSON: bufToB64u(r.clientDataJSON), authenticatorData: bufToB64u(r.authenticatorData), signature: bufToB64u(r.signature), userHandle: r.userHandle ? bufToB64u(r.userHandle) : undefined }
    }
  };
}

export const randomChallenge = () => bufToB64u(crypto.getRandomValues(new Uint8Array(32)));
