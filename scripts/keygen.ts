// Generates an Ed25519 checkpoint-signing key pair into ./keys (git-ignored).
import { generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { keyIdOf } from "../src/crypto.ts";

const dir = "keys";
if (existsSync(`${dir}/checkpoint.key.pem`)) {
  console.error("keys/checkpoint.key.pem already exists; refusing to overwrite.");
  process.exit(1);
}
mkdirSync(dir, { recursive: true });
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
writeFileSync(`${dir}/checkpoint.key.pem`, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
writeFileSync(`${dir}/checkpoint.pub.pem`, publicKey.export({ type: "spki", format: "pem" }));
console.log(`Wrote keys/checkpoint.key.pem and keys/checkpoint.pub.pem (key id ${keyIdOf(publicKey)})`);
