// Starts the hosted Audit Kit API.
// Usage: DATABASE_URL=postgres://... node sdk/src/main.ts
// Env: PORT (default 4000), ADMIN_KEY (enables tenant creation),
//      CHECKPOINT_MINUTES (default 5), RATE_LIMIT_PER_MINUTE.
// Checkpoint keys: reuses ../keys (run `npm run keygen` at the repo root).
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { loadPrivateKey, loadPublicKey } from "../../src/crypto.ts";
import { PgAuditStore } from "./store.ts";
import { AuditKit } from "./kit.ts";
import { createAuditService } from "./service.ts";

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("Set DATABASE_URL.");
  process.exit(1);
}

const keyDir = fileURLToPath(new URL("../../keys/", import.meta.url));
const hasKeys = existsSync(`${keyDir}checkpoint.key.pem`) && existsSync(`${keyDir}checkpoint.pub.pem`);
const signingKey = hasKeys ? loadPrivateKey(readFileSync(`${keyDir}checkpoint.key.pem`, "utf8")) : undefined;
const signingPublicKey = hasKeys ? loadPublicKey(readFileSync(`${keyDir}checkpoint.pub.pem`, "utf8")) : undefined;
if (!hasKeys) console.warn("No keys/ found: checkpoint endpoints will return 503. Run `npm run keygen` at the repo root.");

const pool = new pg.Pool({ connectionString: url, max: 10 });
const port = Number(process.env.PORT ?? 4000);

// Checkpoint every stream that has new events, on a schedule.
if (hasKeys) {
  const minutes = Number(process.env.CHECKPOINT_MINUTES ?? 5);
  const kit = new AuditKit(pool, { signingKey, signingPublicKey });
  const store = new PgAuditStore(pool);
  setInterval(async () => {
    try {
      const { rows } = await pool.query<{ stream: string }>("SELECT DISTINCT stream FROM audit_events");
      for (const { stream } of rows) await kit.checkpoint(stream);
    } catch (e) {
      console.error("scheduled checkpoint failed", e);
    }
    void store;
  }, minutes * 60_000).unref();
}

createAuditService({
  pool,
  signingKey,
  signingPublicKey,
  adminKey: process.env.ADMIN_KEY,
  rateLimitPerMinute: process.env.RATE_LIMIT_PER_MINUTE ? Number(process.env.RATE_LIMIT_PER_MINUTE) : undefined,
}).listen(port, () => console.log(`MedLedger Audit Kit API on http://localhost:${port}${process.env.ADMIN_KEY ? "" : " (set ADMIN_KEY to create tenants)"}`));
