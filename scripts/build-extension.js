// Copies the shared, tested modules from the web app into the extension so both always use identical crypto.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const copy = (from, to) => { fs.mkdirSync(path.dirname(path.join(root, to)), { recursive: true }); fs.copyFileSync(path.join(root, from), path.join(root, to)); };
copy("frontend/js/crypto.js", "extension/js/crypto.js");
copy("frontend/js/totp.js", "extension/js/totp.js");
copy("frontend/vendor/hash-wasm.esm.js", "extension/vendor/hash-wasm.esm.js");
copy("frontend/icons/icon-192.png", "extension/icons/icon-192.png");
copy("frontend/icons/icon-512.png", "extension/icons/icon-512.png");
console.log("extension/ is up to date. Load it via chrome://extensions > Developer mode > Load unpacked.");
