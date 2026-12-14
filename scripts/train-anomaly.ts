// Trains the access-anomaly model from the ledger and prints a summary.
// Usage: DATABASE_URL=postgres://... node scripts/train-anomaly.ts
import pg from "pg";
import { trainFromLedger } from "../src/dlp/anomaly.ts";

if (!process.env.DATABASE_URL) {
  console.error("Set DATABASE_URL.");
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
try {
  const model = await trainFromLedger(pool);
  const actors = model.actors();
  console.log(`Trained behavioural baselines for ${actors.length} user(s) with enough history:`);
  for (const a of actors) console.log(`  ${a}`);
  if (!actors.length) console.log("  (no user has ≥20 record.read events yet)");
} finally {
  await pool.end();
}
