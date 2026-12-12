/**
 * Starts the DELIBERATELY VULNERABLE v0 portal. Training target only.
 * Usage: DATABASE_URL=postgres://... node src/vuln/main-v0.ts
 *
 * Safety rails so this can never be exposed:
 *   - binds to 127.0.0.1 only;
 *   - refuses to start unless ALLOW_VULNERABLE=1 is set;
 *   - connects as the schema owner on purpose (that is VULN-1), so it must point
 *     at a local, synthetic database.
 */
import pg from "pg";
import { createVulnServer } from "./server.ts";

if (process.env.ALLOW_VULNERABLE !== "1") {
  console.error("Refusing to start the vulnerable build. Set ALLOW_VULNERABLE=1 to confirm this is a local training run.");
  process.exit(1);
}

const url = process.env.DATABASE_URL;
if (!url) {
  console.error("Set DATABASE_URL (a local, synthetic database).");
  process.exit(1);
}

const port = Number(process.env.PORT ?? 3200);
const pool = new pg.Pool({ connectionString: url });

createVulnServer(pool).listen(port, "127.0.0.1", () => {
  console.warn(`⚠️  VULNERABLE MedLedger v0 on http://127.0.0.1:${port} — training only, do not expose.`);
});
