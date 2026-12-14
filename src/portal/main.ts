// Starts the portal. Usage: DATABASE_URL=postgres://... node src/portal/main.ts
// Env: PORT (default 3000), COOKIE_SECURE=1 behind HTTPS, CHECKPOINT_MINUTES (default 5).
import { existsSync, readFileSync } from "node:fs";
import pg from "pg";
import { loadPrivateKey, loadPublicKey } from "../crypto.ts";
import { Ledger } from "../ledger.ts";
import { PgStore } from "../pg-store.ts";
import { Dlp } from "../dlp/engine.ts";
import { BehaviorModel } from "../dlp/anomaly.ts";
import { createPortalServer } from "./server.ts";

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("Set DATABASE_URL.");
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: url, max: 10 });
// Separate pool for ledger writes, so a request holding a portal connection can
// always get a ledger connection (no pool-exhaustion deadlock under load).
const ledgerPool = new pg.Pool({ connectionString: url, max: 5 });

const hasKeys = existsSync("keys/checkpoint.key.pem") && existsSync("keys/checkpoint.pub.pem");
const publicKey = hasKeys ? loadPublicKey(readFileSync("keys/checkpoint.pub.pem", "utf8")) : undefined;
const ledger = new Ledger(new PgStore(ledgerPool), {
  signingKey: hasKeys ? loadPrivateKey(readFileSync("keys/checkpoint.key.pem", "utf8")) : undefined,
  signingPublicKey: publicKey,
});

if (hasKeys) {
  const minutes = Number(process.env.CHECKPOINT_MINUTES ?? 5);
  setInterval(() => ledger.checkpoint().catch((e) => console.error("checkpoint failed", e)), minutes * 60_000).unref();
} else {
  console.warn("No keys/ found: ledger checkpoints are off. Run `npm run keygen`.");
}

// Access-anomaly model: trained from the ledger at startup, then hourly.
const model = new BehaviorModel();
model.loadFromLedger(ledgerPool).catch((e) => console.error("anomaly training failed", e));
setInterval(() => model.loadFromLedger(ledgerPool).catch((e) => console.error("anomaly retrain failed", e)), 60 * 60_000).unref();

const port = Number(process.env.PORT ?? 3000);
createPortalServer({
  pool,
  ledger,
  cookieSecure: process.env.COOKIE_SECURE === "1",
  sessionTtlSeconds: 8 * 3600,
  trustedKeys: publicKey ? [publicKey] : [],
  dlp: new Dlp(ledgerPool, ledger, undefined, undefined, model),
}).listen(port, () => console.log(`MedLedger portal on http://localhost:${port}`));
