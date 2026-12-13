// Login-password hashing with Argon2id via WebAssembly (hash-wasm): no native build step, so it runs
// unchanged on Vercel, Docker and plain Node. Output is the standard PHC string, interoperable with the
// native `argon2` package, so hashes created by earlier versions keep verifying.
import crypto from "node:crypto";
import { argon2id, argon2Verify } from "hash-wasm";

export const hashPassword = (password) => argon2id({
  password, salt: crypto.randomBytes(16), parallelism: 1, iterations: 2, memorySize: 19456, hashLength: 32, outputType: "encoded"
});
export const verifyPassword = (hash, password) => argon2Verify({ password, hash }).catch(() => false);
