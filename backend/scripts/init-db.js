import { loadConfig, validateConfig } from "../config.js";
import { createDb, initDatabase } from "../db.js";

const cfg = loadConfig();
validateConfig(cfg);
await initDatabase(createDb(cfg));
console.log("MyVault database is up to date.");
process.exit(0);
