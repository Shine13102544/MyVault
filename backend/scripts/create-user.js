import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { hashPassword, verifyPassword } from "../passhash.js";
import { loadConfig, validateConfig } from "../config.js";
import { createDb, initDatabase } from "../db.js";
import { makeId, nowIso, safeEqual } from "../security.js";
import { createVaultMaterial } from "../../frontend/js/crypto.js"; // same code the browser runs

const cfg = loadConfig();
validateConfig(cfg);
const db = createDb(cfg);
const rl = readline.createInterface({ input, output });

// Hide typing for secrets when running in a real terminal.
function askHidden(question) {
  if (!input.isTTY) return rl.question(question);
  return new Promise(resolve => {
    output.write(question);
    const onKey = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") { return finish(); }
        if (ch === "\u0003") process.exit(130);
        if (ch === "\u007f" || ch === "\b") buf = buf.slice(0, -1); else buf += ch;
      }
    };
    let buf = "";
    const finish = () => { input.setRawMode(false); input.off("data", onKey); output.write("\n"); resolve(buf); };
    rl.pause(); input.setRawMode(true); input.setEncoding("utf8"); input.resume(); input.on("data", onKey);
  });
}

const confirmation = await askHidden("พิมพ์ SETUP_CONFIRMATION จาก .env เพื่อยืนยันการสร้างบัญชี: ");
if (!cfg.setupPhrase || !safeEqual(confirmation, cfg.setupPhrase)) { console.error("ยืนยันไม่ถูกต้อง ยกเลิกการตั้งค่า"); process.exit(1); }
if (cfg.setupPhrase === "I-UNDERSTAND-THIS-IS-A-ONE-TIME-SETUP") { console.error("กรุณาเปลี่ยน SETUP_CONFIRMATION ใน .env เป็นวลีของคุณเองก่อน"); process.exit(1); }

const email = (await rl.question("Email: ")).trim().toLowerCase();
const loginPassword = await askHidden("Login password (อย่างน้อย 14 ตัวอักษร): ");
const masterPassword = await askHidden("Master password (ควรเป็นวลีสุ่มยาว ไม่ซ้ำกับ Login): ");
const confirmMaster = await askHidden("ยืนยัน Master password: ");
rl.close();

if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("รูปแบบอีเมลไม่ถูกต้อง");
if (loginPassword.length < 14) throw new Error("Login password ต้องมีอย่างน้อย 14 ตัวอักษร");
if (masterPassword.length < 16 || masterPassword !== confirmMaster) throw new Error("Master password ต้องมีอย่างน้อย 16 ตัวอักษรและตรงกัน");
if (masterPassword === loginPassword) throw new Error("Master password ต้องไม่ซ้ำกับ Login password");

await initDatabase(db);
if ((await db.execute("SELECT id FROM users LIMIT 1")).rows.length) throw new Error("มีบัญชีอยู่แล้ว ระบบนี้รองรับผู้ใช้หลักเพียงคนเดียว");

const loginHash = await hashPassword(loginPassword);
const { master, recovery } = await createVaultMaterial(masterPassword);

await db.execute({
  sql: `INSERT INTO users (id, email, login_password_hash, vault_salt, vault_kdf_json, wrapped_vault_key, wrapped_vault_key_iv,
                           recovery_wrapped_key, recovery_iv, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  args: [makeId(), email, loginHash, master.salt, JSON.stringify(master.kdf), master.wrappedKey, master.iv, recovery.wrappedKey, recovery.iv, nowIso()]
});

console.log("\nสร้างบัญชี MyVault สำเร็จ\n");
console.log("RECOVERY KEY (แสดงครั้งเดียว จดหรือพิมพ์เก็บไว้ในที่ปลอดภัย แยกจากอุปกรณ์นี้):\n");
console.log("  " + recovery.recoveryKey + "\n");
console.log("ถ้าลืม Master Password และไม่มี Recovery Key นี้ จะกู้ข้อมูลไม่ได้อีก");
process.exit(0);
