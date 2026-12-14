// Anomaly model wired through the DLP engine, against Postgres.
// Skipped unless TEST_DATABASE_URL is set. Part of `npm run test:db`.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { trainFromLedger } from "../src/dlp/anomaly.ts";
import { Dlp } from "../src/dlp/engine.ts";
import { DEFAULT_POLICY, type DlpPolicy } from "../src/dlp/policy.ts";
import { Ledger } from "../src/ledger.ts";
import { PgStore } from "../src/pg-store.ts";
import type { SessionUser } from "../src/portal/http.ts";

const url = process.env.TEST_DATABASE_URL;

describe("anomaly detection through the DLP engine", { skip: !url && "set TEST_DATABASE_URL to run" }, () => {
  let pool: pg.Pool;
  const actorId = randomUUID();
  const actor = `user:${actorId}`;
  const doctor: SessionUser = { id: actorId, role: "doctor", displayName: "Dr. Test", patientId: null };
  let clock = Date.UTC(2026, 10, 2, 3, 30, 0); // 09:00 IST
  let ledger: Ledger;

  // High volume thresholds so the burst below trips ONLY the anomaly model, not the volume rule.
  const policy: DlpPolicy = structuredClone(DEFAULT_POLICY);
  policy.readVolume.byRole.doctor = { alertAbove: 100, blockAbove: 200 };

  before(async () => {
    assert.ok(new URL(url!).pathname.slice(1).endsWith("_test"), "db name must end in _test");
    pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query(readFileSync("db/schema.sql", "utf8"));
    ledger = new Ledger(new PgStore(pool), { now: () => new Date(clock) });

    // Baseline history: 6 working days, ~09:00 IST, 3 regular patients, 5 reads/day.
    for (let day = 0; day < 6; day++) {
      clock = Date.UTC(2026, 10, 2 + day, 3, 30, 0);
      for (let i = 0; i < 5; i++) {
        clock += 2 * 60_000;
        await ledger.append({ kind: "record.read", actor, subject: `patient:${i % 3}`, payload: {} });
      }
    }
  });
  after(async () => await pool?.end());

  it("builds a baseline for a user with enough history", async () => {
    const model = await trainFromLedger(pool);
    assert.ok(model.has(actor));
  });

  it("flags an out-of-character bulk-access burst as an anomaly", async () => {
    const model = await trainFromLedger(pool);

    // Current window: a burst of distinct new patients (below the volume threshold).
    const nowMs = Date.UTC(2026, 11, 1, 6, 0, 0); // 11:30 IST, a normal hour
    for (let k = 0; k < 15; k++) {
      clock = nowMs + k * 10_000;
      await ledger.append({ kind: "record.read", actor, subject: `patient:burst-${k}`, payload: {} });
    }

    clock = nowMs + 150_000;
    const dlp = new Dlp(pool, ledger, policy, () => new Date(nowMs + 150_000), model);
    await dlp.checkRead(doctor, randomUUID()); // opening yet another new patient

    const anomalies = (await pool.query("SELECT * FROM ledger_entries WHERE kind = 'dlp.anomaly' AND actor = $1", [actor])).rows;
    assert.equal(anomalies.length, 1);
    assert.ok(anomalies[0].payload.score >= 0.7);
    assert.ok(Array.isArray(anomalies[0].payload.reasons) && anomalies[0].payload.reasons.length > 0);
  });

  it("does not flag a normal in-pattern access", async () => {
    const model = await trainFromLedger(pool);
    // A quiet day: one read at a normal hour, no burst.
    const nowMs = Date.UTC(2026, 11, 2, 3, 40, 0); // 09:10 IST
    clock = nowMs;
    const dlp = new Dlp(pool, ledger, policy, () => new Date(nowMs), model);
    const before = (await pool.query("SELECT count(*) AS n FROM ledger_entries WHERE kind = 'dlp.anomaly'")).rows[0].n;
    await dlp.checkRead(doctor, "11111111-1111-1111-1111-111111111111"); // historical-looking, single access
    const after = (await pool.query("SELECT count(*) AS n FROM ledger_entries WHERE kind = 'dlp.anomaly'")).rows[0].n;
    assert.equal(after, before);
  });
});
