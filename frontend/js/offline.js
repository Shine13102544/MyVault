// Read-only offline copy: only ciphertext (plus platform names) is stored, never keys or decrypted data.
const DB = "myvault-offline", STORE = "snapshot", KEY = "current";
const open = () => new Promise((resolve, reject) => {
  const req = indexedDB.open(DB, 1);
  req.onupgradeneeded = () => req.result.createObjectStore(STORE);
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
const run = async (mode, fn) => { const db = await open(); return new Promise((res, rej) => { const tx = db.transaction(STORE, mode); const out = fn(tx.objectStore(STORE)); tx.oncomplete = () => { db.close(); res(out.result); }; tx.onerror = () => { db.close(); rej(tx.error); }; }); };
export const saveSnapshot = (snap) => run("readwrite", s => s.put({ ...snap, savedAt: new Date().toISOString() }, KEY)).catch(() => {});
export const loadSnapshot = () => run("readonly", s => s.get(KEY)).catch(() => null);
export const clearSnapshot = () => run("readwrite", s => s.delete(KEY)).catch(() => {});
