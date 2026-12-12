// Data-loss prevention rules, end to end against Postgres. Uses tiny thresholds so
// limits are reachable in a test. Skipped unless TEST_DATABASE_URL is set.  Run: npm run test:db
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { Dlp } from "../src/dlp/engine.ts";
import { DEFAULT_POLICY, type DlpPolicy } from "../src/dlp/policy.ts";
import { verhoeffCheckDigit } from "../src/dlp/scanner.ts";
import { Ledger, verifyChain } from "../src/ledger.ts";
import { PgStore } from "../src/pg-store.ts";
import { asUser } from "../src/portal/db.ts";
import { createPortalServer } from "../src/portal/server.ts";
import { DEMO_PASSWORD, DEMO_USERS, seedPortal, type DemoUserKey, type SeedResult } from "../scripts/seed-portal.ts";

const url = process.env.TEST_DATABASE_URL;

const TEST_POLICY: DlpPolicy = {
  readVolume: {
    windowMinutes: 10,
    byRole: {
      doctor: { alertAbove: 2, blockAbove: 4 },
      nurse: { alertAbove: 2, blockAbove: 4 },
      billing: { alertAbove: 2, blockAbove: 3 },
    },
  },
  breakGlassPerDay: { alertAbove: 1, blockAbove: 2 },
  export: { maxPatientsPerExport: { doctor: 2, patient: 1 }, maxExportsPerHour: { doctor: 3, patient: 2 } },
  loginLockout: { maxFailures: 3, windowMinutes: 15 },
  offHours: { timeZone: "Asia/Kolkata", startHour: 0, endHour: 0 }, // never: tested separately below
};

describe("data-loss prevention", { skip: !url && "set TEST_DATABASE_URL to run DLP tests" }, () => {
  let pool: pg.Pool;
  let ledgerPool: pg.Pool;
  let ledger: Ledger;
  let server: Server;
  let base: string;
  let seed: SeedResult;
  let meeraPatients: string[];
  const cookies: Partial<Record<DemoUserKey, string>> = {};

  before(async () => {
    const dbName = new URL(url!).pathname.slice(1);
    assert.ok(dbName.endsWith("_test"), `refusing to wipe database "${dbName}": name must end in _test`);
    pool = new pg.Pool({ connectionString: url });
    ledgerPool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query(readFileSync("db/schema.sql", "utf8"));
    await pool.query(readFileSync("db/portal.sql", "utf8"));
    seed = await seedPortal(pool);

    // Give Dr. Meera 8 patients so she can hit the read-volume limit.
    const extra: string[] = [];
    for (let i = 0; i < 6; i++) {
      const id = (await pool.query<{ id: string }>(
        "INSERT INTO patients (mrn, full_name, date_of_birth) VALUES ($1, $2, '1990-01-01') RETURNING id",
        [`MRN-20${i}`, `Synthetic Patient ${i}`],
      )).rows[0].id;
      await pool.query("INSERT INTO care_assignments (user_id, patient_id) VALUES ($1, $2)", [seed.users.drMeera, id]);
      extra.push(id);
    }
    meeraPatients = [seed.patients.lakshmi, seed.patients.daniel, ...extra];

    ledger = new Ledger(new PgStore(ledgerPool));
    server = createPortalServer({
      pool, ledger, cookieSecure: false, sessionTtlSeconds: 3600, trustedKeys: [], dlp: new Dlp(ledgerPool, ledger, TEST_POLICY),
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(async () => {
    await new Promise((r) => server?.close(r));
    await pool?.end();
    await ledgerPool?.end();
  });

  async function login(who: DemoUserKey): Promise<string> {
    if (cookies[who]) return cookies[who]!;
    const res = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: DEMO_USERS[who].email, password: DEMO_PASSWORD }),
    });
    assert.equal(res.status, 200, `login as ${who}`);
    return (cookies[who] = res.headers.get("set-cookie")!.split(";")[0]);
  }

  async function call(method: string, path: string, as?: DemoUserKey, body?: unknown) {
    const headers: Record<string, string> = {};
    if (as) headers.cookie = await login(as);
    if (body !== undefined) headers["content-type"] = "application/json";
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
  }

  const entries = async (kind: string, actor?: string) =>
    (await pool.query(
      `SELECT * FROM ledger_entries WHERE kind = $1 ${actor ? "AND actor = $2" : ""} ORDER BY seq`,
      actor ? [kind, actor] : [kind],
    )).rows;
  const rule = (rows: any[], r: string): { payload: Record<string, any> }[] => rows.filter((x) => x.payload.rule === r);

  describe("read volume", () => {
    it("alerts once above the soft limit and blocks above the hard limit", async () => {
      const meera = `user:${seed.users.drMeera}`;
      for (const [i, id] of meeraPatients.slice(0, 4).entries()) {
        const r = await call("GET", `/api/patients/${id}/visits`, "drMeera");
        assert.equal(r.status, 200, `read ${i + 1}`);
      }
      assert.equal(rule(await entries("dlp.alert", meera), "read_volume").length, 1, "one alert, not one per read");

      const fifth = await call("GET", `/api/patients/${meeraPatients[4]}/visits`, "drMeera");
      assert.equal(fifth.status, 429);
      assert.equal(fifth.body.visits, undefined, "no data in a blocked response");
      const blocked = rule(await entries("dlp.blocked", meera), "read_volume");
      assert.equal(blocked.length, 1);
      assert.equal(blocked[0].payload.distinctPatients, 5);
      const reads = (await entries("record.read", meera)).map((e) => e.subject);
      assert.ok(!reads.includes(`patient:${meeraPatients[4]}`), "blocked read is not recorded as a read");
    });

    it("still allows re-opening a record already opened in the window", async () => {
      assert.equal((await call("GET", `/api/patients/${meeraPatients[0]}/visits`, "drMeera")).status, 200);
    });

    it("counts demographics reads too", async () => {
      assert.equal((await call("GET", `/api/patients/${meeraPatients[5]}`, "drMeera")).status, 429);
    });
  });

  describe("column-level protection", () => {
    it("billing sees demographics without the phone number", async () => {
      const r = await call("GET", `/api/patients/${seed.patients.asha}`, "billingRavi");
      assert.equal(r.status, 200);
      assert.equal(r.body.phone, null);
    });

    it("clinical staff assigned to the patient see the phone number", async () => {
      const r = await call("GET", `/api/patients/${seed.patients.asha}`, "nurseKavya");
      assert.match(r.body.phone, /^\+91/);
    });

    it("the portal role can't select the phone column directly", async () => {
      await assert.rejects(
        asUser(pool, seed.users.billingRavi, (c) => c.query("SELECT phone FROM patients")),
        /permission denied/,
      );
    });
  });

  describe("exports", () => {
    const aadhaarBase = "23456789012";
    const aadhaar = aadhaarBase + verhoeffCheckDigit(aadhaarBase);

    it("flags identifiers typed into a clinical note", async () => {
      const r = await call("POST", `/api/patients/${seed.patients.asha}/visits`, "drAnand", {
        reason: "Insurance paperwork",
        notes: `Patient read out Aadhaar ${aadhaar} and card 4111 1111 1111 1111 at the desk.`,
      });
      assert.equal(r.status, 201);
      const flagged = rule(await entries("dlp.alert"), "identifier_in_note");
      assert.deepEqual(flagged.at(-1)!.payload.types, ["aadhaar", "card"]);
    });

    it("patient exports their own record with identifiers redacted", async () => {
      const r = await call("POST", "/api/exports", "patientAsha", { patientIds: [seed.patients.asha], purpose: "Second opinion" });
      assert.equal(r.status, 200);
      assert.match(r.headers.get("content-disposition")!, /attachment; filename="medledger-export-/);
      const notes = r.body.patients[0].visits.map((v: { notes: string }) => v.notes).join("\n");
      assert.ok(!notes.includes(aadhaar));
      assert.ok(!notes.includes("4111 1111 1111 1111"));
      assert.match(notes, /\[REDACTED:aadhaar\].*\[REDACTED:card\]/);
      assert.equal(r.body.redactions, 2);

      const logged = (await entries("record.exported", `user:${seed.users.patientAsha}`)).at(-1)!;
      assert.equal(logged.subject, `patient:${seed.patients.asha}`);
      assert.equal(logged.payload.exportId, r.body.exportId);
      assert.match(logged.payload.bundleDigest, /^[0-9a-f]{64}$/);
    });

    it("patient can't export someone else", async () => {
      const r = await call("POST", "/api/exports", "patientAsha", { patientIds: [seed.patients.vikram], purpose: "curious" });
      assert.equal(r.status, 404);
    });

    it("nurses, billing and admins can't export", async () => {
      for (const who of ["nurseKavya", "billingRavi", "adminSam"] as const) {
        const r = await call("POST", "/api/exports", who, { patientIds: [seed.patients.asha], purpose: "testing" });
        assert.equal(r.status, 403, who);
      }
    });

    it("blocks bulk export and records it", async () => {
      const r = await call("POST", "/api/exports", "drAnand", {
        patientIds: [seed.patients.asha, seed.patients.vikram, seed.patients.daniel], purpose: "Research dataset",
      });
      assert.equal(r.status, 403);
      assert.match(r.body.error, /Bulk export/);
      const b = rule(await entries("dlp.blocked", `user:${seed.users.drAnand}`), "bulk_export");
      assert.equal(b.at(-1)!.payload.requestedPatients, 3);
    });

    it("rate-limits exports per hour", async () => {
      const body = { patientIds: [seed.patients.asha, seed.patients.vikram], purpose: "Referral to cardiology" };
      for (let i = 1; i <= 3; i++) assert.equal((await call("POST", "/api/exports", "drAnand", body)).status, 200, `export ${i}`);
      const r = await call("POST", "/api/exports", "drAnand", body);
      assert.equal(r.status, 429);
      assert.equal(rule(await entries("dlp.blocked", `user:${seed.users.drAnand}`), "export_rate").length, 1);
    });
  });

  describe("break-glass", () => {
    const reason = "Covering ED overnight, patient arrived unresponsive";

    it("records opened by break-glass can't be exported", async () => {
      // Dr. Meera has exports left; give her break-glass on one of Dr. Anand's patients.
      assert.equal((await call("POST", "/api/break-glass", "drMeera", { mrn: seed.mrns.vikram, reason })).status, 201);
      const r = await call("POST", "/api/exports", "drMeera", { patientIds: [seed.patients.vikram], purpose: "Take home" });
      assert.equal(r.status, 403);
      assert.equal(rule(await entries("dlp.blocked", `user:${seed.users.drMeera}`), "break_glass_export").length, 1);
    });

    it("alerts on repeated use and then blocks", async () => {
      const kavya = `user:${seed.users.nurseKavya}`;
      assert.equal((await call("POST", "/api/break-glass", "nurseKavya", { mrn: seed.mrns.lakshmi, reason })).status, 201);
      assert.equal(rule(await entries("dlp.alert", kavya), "break_glass_volume").length, 0);
      assert.equal((await call("POST", "/api/break-glass", "nurseKavya", { mrn: seed.mrns.daniel, reason })).status, 201);
      const alerts = rule(await entries("dlp.alert", kavya), "break_glass_volume");
      assert.equal(alerts.length, 1);
      assert.equal(alerts[0].payload.severity, "high");
      assert.equal((await call("POST", "/api/break-glass", "nurseKavya", { mrn: seed.mrns.vikram, reason })).status, 429);
    });
  });

  describe("login lockout", () => {
    it("locks an account after repeated failures, even for the right password", async () => {
      const email = DEMO_USERS.billingRavi.email;
      for (let i = 0; i < 3; i++) {
        assert.equal((await call("POST", "/api/login", undefined, { email, password: "wrong" })).status, 401);
      }
      const r = await call("POST", "/api/login", undefined, { email, password: DEMO_PASSWORD });
      assert.equal(r.status, 429);
      assert.equal(rule(await entries("dlp.blocked", "anonymous"), "login_lockout").length, 1);
    });

    it("doesn't lock other accounts", async () => {
      const r = await call("POST", "/api/login", undefined, { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD });
      assert.equal(r.status, 200);
    });
  });

  describe("off-hours access", () => {
    it("raises a low-severity alert for a read at 02:00 IST", async () => {
      const at2am = () => new Date("2026-12-10T20:30:00Z");
      const dlp = new Dlp(ledgerPool, ledger, DEFAULT_POLICY, at2am);
      const nurse = { id: seed.users.nurseKavya, role: "nurse" as const, displayName: "", patientId: null };
      await dlp.checkRead(nurse, seed.patients.asha);
      const a = rule(await entries("dlp.alert", `user:${seed.users.nurseKavya}`), "off_hours");
      assert.equal(a.length, 1);
      assert.equal(a[0].payload.severity, "low");
    });

    it("does not alert during the day", async () => {
      const at10am = () => new Date("2026-12-11T04:30:00Z");
      const dlp = new Dlp(ledgerPool, ledger, DEFAULT_POLICY, at10am);
      const doctor = { id: seed.users.drAnand, role: "doctor" as const, displayName: "", patientId: null };
      await dlp.checkRead(doctor, seed.patients.asha);
      assert.equal(rule(await entries("dlp.alert", `user:${seed.users.drAnand}`), "off_hours").length, 0);
    });
  });

  describe("admin view", () => {
    it("lists alerts and blocks with names, admin only", async () => {
      assert.equal((await call("GET", "/api/admin/alerts", "drAnand")).status, 403);
      const r = await call("GET", "/api/admin/alerts", "adminSam");
      assert.equal(r.status, 200);
      const rules = new Set(r.body.map((e: { payload: { rule: string } }) => e.payload.rule));
      for (const x of ["read_volume", "bulk_export", "export_rate", "break_glass_export", "break_glass_volume", "login_lockout", "identifier_in_note"]) {
        assert.ok(rules.has(x), `missing ${x}`);
      }
      assert.ok(r.body.some((e: { actorName: string }) => e.actorName === "Dr. Meera Pillai"));
    });

    it("leaves a ledger that verifies end to end", async () => {
      const store = new PgStore(ledgerPool);
      const report = verifyChain(await store.range(1), [], []);
      assert.ok(report.ok, JSON.stringify(report.issues));
    });
  });
});
