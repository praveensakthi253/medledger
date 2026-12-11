// Usage: DATABASE_URL=postgres://... node src/cli/verify.ts [--pub keys/checkpoint.pub.pem] [--json]
// Exits 0 if the ledger is intact, 2 if tampering is detected.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import pg from "pg";
import { loadPublicKey } from "../crypto.ts";
import { verifyChain } from "../ledger.ts";
import { PgStore } from "../pg-store.ts";

const { values } = parseArgs({
  options: {
    pub: { type: "string", multiple: true, default: ["keys/checkpoint.pub.pem"] },
    json: { type: "boolean", default: false },
  },
});

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("Set DATABASE_URL.");
  process.exit(1);
}

const pool = new pg.Pool({ connectionString: url });
try {
  const store = new PgStore(pool);
  const keys = values.pub.map((p) => loadPublicKey(readFileSync(p, "utf8")));
  const report = verifyChain(await store.range(1), await store.checkpoints(), keys);

  if (values.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Checked ${report.entriesChecked} entries and ${report.checkpointsChecked} checkpoints.`);
    console.log(`Anchored by a signed checkpoint through seq ${report.anchoredThrough}.`);
    if (report.ok) {
      console.log("OK: no tampering detected.");
    } else {
      console.log(`TAMPERING DETECTED (${report.issues.length} issues):`);
      for (const i of report.issues) console.log(`  seq ${i.seq}  ${i.code}  ${i.detail}`);
    }
  }
  process.exitCode = report.ok ? 0 : 2;
} finally {
  await pool.end();
}
