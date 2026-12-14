// Writes an evidence bundle for one stream to stdout.
// Usage: DATABASE_URL=postgres://... node sdk/src/cli/export.ts <stream> [--pub keys/checkpoint.pub.pem]
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import pg from "pg";
import { PgAuditStore } from "../store.ts";
import { exportStream } from "../export.ts";

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: { pub: { type: "string", default: "keys/checkpoint.pub.pem" } },
});

const stream = positionals[0];
if (!stream || !process.env.DATABASE_URL) {
  console.error("Usage: DATABASE_URL=... node sdk/src/cli/export.ts <stream> [--pub keys/checkpoint.pub.pem]");
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
try {
  const bundle = await exportStream(new PgAuditStore(pool), stream, readFileSync(values.pub, "utf8"));
  process.stdout.write(JSON.stringify(bundle, null, 2) + "\n");
  console.error(`Exported ${bundle.events.length} events and ${bundle.checkpoints.length} checkpoints for stream "${stream}" (key ${bundle.keyId}).`);
} finally {
  await pool.end();
}
