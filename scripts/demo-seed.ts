// Appends 20 synthetic insurance claims concurrently, then signs a checkpoint.
// Usage: DATABASE_URL=postgres://... node scripts/demo-seed.ts
import { readFileSync } from "node:fs";
import pg from "pg";
import { loadPrivateKey, loadPublicKey } from "../src/crypto.ts";
import { Ledger } from "../src/ledger.ts";
import { PgStore } from "../src/pg-store.ts";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const ledger = new Ledger(new PgStore(pool), {
  signingKey: loadPrivateKey(readFileSync("keys/checkpoint.key.pem", "utf8")),
  signingPublicKey: loadPublicKey(readFileSync("keys/checkpoint.pub.pem", "utf8")),
});
await Promise.all(
  Array.from({ length: 20 }, (_, i) =>
    ledger.append({
      kind: "claim.submitted",
      actor: "service:billing-sync",
      subject: `claim:C-${100 + i}`,
      payload: { amountPaise: 150_000 + i * 2_500, payer: "SYNTH-INSURER", patientRef: `P-${2000 + i}` },
    }),
  ),
);
const cp = await ledger.checkpoint();
console.log(`Appended 20 entries; signed checkpoint at seq ${cp?.seq}.`);
await pool.end();
