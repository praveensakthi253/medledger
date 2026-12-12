// Integration tests against a real Postgres. Skipped unless TEST_DATABASE_URL is set.
// The database is wiped, so its name must end in _test.  Run: npm run test:db
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { readFileSync } from "node:fs";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { Dlp } from "../src/dlp/engine.ts";
import { Ledger, verifyChain } from "../src/ledger.ts";
import { PgStore } from "../src/pg-store.ts";
import { asUser } from "../src/portal/db.ts";
import { createPortalServer } from "../src/portal/server.ts";
import { DEMO_PASSWORD, DEMO_USERS, seedPortal, type DemoUserKey, type SeedResult } from "../scripts/seed-portal.ts";

const url = process.env.TEST_DATABASE_URL;

describe("portal", { skip: !url && "set TEST_DATABASE_URL to run portal tests" }, () => {
  let pool: pg.Pool;
  let ledgerPool: pg.Pool;
  let ledger: Ledger;
  let server: Server;
  let base: string;
  let seed: SeedResult;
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
    ledger = new Ledger(new PgStore(ledgerPool));
    server = createPortalServer({
      pool, ledger, cookieSecure: false, sessionTtlSeconds: 3600, trustedKeys: [], dlp: new Dlp(ledgerPool, ledger),
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });

  after(async () => {
    await new Promise((r) => server?.close(r));
    await pool?.end();
    await ledgerPool?.end();
  });

  async function call(method: string, path: string, opts: { as?: DemoUserKey; body?: unknown; headers?: Record<string, string> } = {}) {
    const headers: Record<string, string> = { ...opts.headers };
    if (opts.as) headers.cookie = await login(opts.as);
    if (opts.body !== undefined) headers["content-type"] ??= "application/json";
    const res = await fetch(base + path, {
      method,
      headers,
      body: opts.body === undefined ? undefined : typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, headers: res.headers };
  }

  async function login(who: DemoUserKey): Promise<string> {
    if (cookies[who]) return cookies[who]!;
    const res = await fetch(`${base}/api/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: DEMO_USERS[who].email, password: DEMO_PASSWORD }),
    });
    assert.equal(res.status, 200, `login as ${who}`);
    const sid = res.headers.get("set-cookie")!.split(";")[0];
    cookies[who] = sid;
    return sid;
  }

  const ledgerCount = async () => Number((await pool.query("SELECT count(*) FROM ledger_entries")).rows[0].count);
  const lastEntry = async () => (await pool.query("SELECT * FROM ledger_entries ORDER BY seq DESC LIMIT 1")).rows[0];

  // ── Authentication ────────────────────────────────────────────────────────
  describe("authentication", () => {
    it("rejects requests without a session", async () => {
      assert.equal((await call("GET", "/api/patients")).status, 401);
    });

    it("rejects a wrong password with the same message as an unknown email", async () => {
      const wrong = await call("POST", "/api/login", { body: { email: DEMO_USERS.drAnand.email, password: "nope" } });
      const unknown = await call("POST", "/api/login", { body: { email: "nobody@demo.medledger.test", password: "nope" } });
      assert.equal(wrong.status, 401);
      assert.deepEqual(wrong.body, unknown.body);
      assert.equal((await lastEntry()).kind, "auth.login_failed");
    });

    it("sets an HttpOnly, SameSite=Strict session cookie and stores only its hash", async () => {
      const res = await call("POST", "/api/login", { body: { email: DEMO_USERS.nurseKavya.email, password: DEMO_PASSWORD } });
      const cookie = res.headers.get("set-cookie")!;
      assert.match(cookie, /HttpOnly/);
      assert.match(cookie, /SameSite=Strict/);
      const token = cookie.split(";")[0].slice("sid=".length);
      const stored = await pool.query("SELECT 1 FROM sessions WHERE token_hash = $1", [token]);
      assert.equal(stored.rowCount, 0, "raw token must not be stored");
    });

    it("invalidates the session on logout", async () => {
      const res = await call("POST", "/api/login", { body: { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD } });
      const sid = res.headers.get("set-cookie")!.split(";")[0];
      await call("POST", "/api/logout", { body: {}, headers: { cookie: sid } });
      assert.equal((await call("GET", "/api/me", { headers: { cookie: sid } })).status, 401);
    });
  });

  // ── Access matrix ─────────────────────────────────────────────────────────
  describe("who sees which patients", () => {
    const visible = async (who: DemoUserKey) =>
      ((await call("GET", "/api/patients", { as: who })).body as { id: string }[]).map((p) => p.id).sort();

    it("doctor sees only assigned patients", async () => {
      assert.deepEqual(await visible("drAnand"), [seed.patients.asha, seed.patients.vikram].sort());
    });
    it("nurse sees only assigned patients", async () => {
      assert.deepEqual(await visible("nurseKavya"), [seed.patients.asha]);
    });
    it("patient sees only themselves", async () => {
      assert.deepEqual(await visible("patientAsha"), [seed.patients.asha]);
    });
    it("billing sees all patients' demographics", async () => {
      assert.equal((await visible("billingRavi")).length, 4);
    });
    it("admin sees no patients (IT staff have no clinical access)", async () => {
      assert.deepEqual(await visible("adminSam"), []);
    });
  });

  describe("clinical records", () => {
    it("doctor reads an assigned patient's visits", async () => {
      const r = await call("GET", `/api/patients/${seed.patients.asha}/visits`, { as: "drAnand" });
      assert.equal(r.status, 200);
      assert.equal(r.body.access, "assigned");
      assert.equal(r.body.visits.length, 2);
    });

    it("doctor gets 404 (not 403) for an unassigned patient", async () => {
      assert.equal((await call("GET", `/api/patients/${seed.patients.lakshmi}`, { as: "drAnand" })).status, 404);
      assert.equal((await call("GET", `/api/patients/${seed.patients.lakshmi}/visits`, { as: "drAnand" })).status, 404);
    });

    it("patient can't read another patient's record by changing the id (IDOR)", async () => {
      assert.equal((await call("GET", `/api/patients/${seed.patients.vikram}/visits`, { as: "patientAsha" })).status, 404);
    });

    it("billing can't read clinical notes", async () => {
      assert.equal((await call("GET", `/api/patients/${seed.patients.asha}/visits`, { as: "billingRavi" })).status, 404);
    });

    it("nurse can read but not write visits", async () => {
      assert.equal((await call("GET", `/api/patients/${seed.patients.asha}/visits`, { as: "nurseKavya" })).status, 200);
      const w = await call("POST", `/api/patients/${seed.patients.asha}/visits`, { as: "nurseKavya", body: { reason: "x" } });
      assert.equal(w.status, 403);
    });

    it("doctor records a visit; ledger stores a digest, not the note", async () => {
      const r = await call("POST", `/api/patients/${seed.patients.vikram}/visits`, {
        as: "drAnand",
        body: { reason: "Foot exam", notes: "Monofilament sensation intact.", diagnosisCodes: ["E11.9"] },
      });
      assert.equal(r.status, 201);
      const e = await lastEntry();
      assert.equal(e.kind, "visit.created");
      assert.match(e.payload.contentDigest, /^[0-9a-f]{64}$/);
      assert.ok(!JSON.stringify(e.payload).includes("Monofilament"));
    });

    it("doctor can't write a visit for an unassigned patient", async () => {
      const r = await call("POST", `/api/patients/${seed.patients.daniel}/visits`, { as: "drAnand", body: { reason: "x" } });
      assert.equal(r.status, 404);
    });

    it("rejects malformed ids and diagnosis codes with 400", async () => {
      assert.equal((await call("GET", "/api/patients/1%20OR%201=1/visits", { as: "drAnand" })).status, 400);
      const bad = await call("POST", `/api/patients/${seed.patients.asha}/visits`, {
        as: "drAnand", body: { reason: "x", diagnosisCodes: ["<script>"] },
      });
      assert.equal(bad.status, 400);
    });
  });

  describe("claims", () => {
    it("patient sees only their own claims", async () => {
      const r = await call("GET", "/api/claims", { as: "patientAsha" });
      assert.equal(r.status, 200);
      assert.ok(r.body.length > 0);
      assert.ok(r.body.every((c: { patientId: string }) => c.patientId === seed.patients.asha));
    });

    it("doctors can't see claims", async () => {
      assert.equal((await call("GET", "/api/claims", { as: "drAnand" })).status, 403);
    });

    it("billing moves a claim through allowed states only", async () => {
      const claims = (await call("GET", "/api/claims", { as: "billingRavi" })).body as { id: string; status: string }[];
      const submitted = claims.find((c) => c.status === "submitted")!;
      assert.equal((await call("PATCH", `/api/claims/${submitted.id}`, { as: "billingRavi", body: { status: "paid" } })).status, 409);
      assert.equal((await call("PATCH", `/api/claims/${submitted.id}`, { as: "billingRavi", body: { status: "approved" } })).status, 200);
      const e = await lastEntry();
      assert.equal(e.kind, "claim.adjusted");
      assert.deepEqual(e.payload, { from: "submitted", to: "approved" });
    });

    it("patient can't change a claim", async () => {
      const claims = (await call("GET", "/api/claims", { as: "patientAsha" })).body as { id: string }[];
      assert.equal((await call("PATCH", `/api/claims/${claims[0].id}`, { as: "patientAsha", body: { status: "paid" } })).status, 403);
    });
  });

  // ── Break-glass ───────────────────────────────────────────────────────────
  describe("break-glass", () => {
    it("requires a real reason", async () => {
      const r = await call("POST", "/api/break-glass", { as: "drAnand", body: { mrn: seed.mrns.lakshmi, reason: "emergency" } });
      assert.equal(r.status, 400);
    });

    it("is not available to billing or patients", async () => {
      const body = { mrn: seed.mrns.lakshmi, reason: "I would really like to see this record" };
      assert.equal((await call("POST", "/api/break-glass", { as: "billingRavi", body })).status, 403);
      assert.equal((await call("POST", "/api/break-glass", { as: "patientAsha", body })).status, 403);
    });

    it("grants time-limited access that is logged and flagged", async () => {
      const r = await call("POST", "/api/break-glass", {
        as: "drAnand",
        body: { mrn: seed.mrns.lakshmi, reason: "Patient unconscious in ED, need allergy and medication history" },
      });
      assert.equal(r.status, 201);
      const grant = await lastEntry();
      assert.equal(grant.kind, "access.break_glass");
      assert.match(grant.payload.reason, /unconscious/);

      const v = await call("GET", `/api/patients/${seed.patients.lakshmi}/visits`, { as: "drAnand" });
      assert.equal(v.status, 200);
      assert.equal(v.body.access, "break_glass");
      const read = await lastEntry();
      assert.equal(read.kind, "record.read");
      assert.equal(read.payload.breakGlass, true);
    });

    it("expires", async () => {
      await pool.query("UPDATE break_glass_grants SET expires_at = now() - interval '1 second'");
      assert.equal((await call("GET", `/api/patients/${seed.patients.lakshmi}/visits`, { as: "drAnand" })).status, 404);
    });
  });

  // ── Audit ─────────────────────────────────────────────────────────────────
  describe("audit trail", () => {
    it("logs every read of a clinical record before returning it", async () => {
      const before = await ledgerCount();
      await call("GET", `/api/patients/${seed.patients.asha}/visits`, { as: "nurseKavya" });
      assert.equal(await ledgerCount(), before + 1);
      const e = await lastEntry();
      assert.equal(e.subject, `patient:${seed.patients.asha}`);
      assert.equal(e.payload.resource, "visits");
    });

    it("is readable by admin only", async () => {
      assert.equal((await call("GET", "/api/admin/audit", { as: "drAnand" })).status, 403);
      const r = await call("GET", "/api/admin/audit", { as: "adminSam" });
      assert.equal(r.status, 200);
      assert.equal(r.body.integrity.ok, true);
    });

    it("admin assigns a patient, and the doctor can then see them", async () => {
      const r = await call("POST", "/api/admin/assignments", {
        as: "adminSam", body: { userId: seed.users.drAnand, patientId: seed.patients.daniel },
      });
      assert.equal(r.status, 201);
      assert.equal((await call("GET", `/api/patients/${seed.patients.daniel}`, { as: "drAnand" })).status, 200);
      assert.equal((await lastEntry()).kind, "record.read");
    });

    it("leaves a ledger that verifies end to end", async () => {
      const store = new PgStore(ledgerPool);
      const report = verifyChain(await store.range(1), [], []);
      assert.ok(report.ok, JSON.stringify(report.issues));
      assert.ok(report.entriesChecked > 20);
    });
  });

  // ── Defence in depth: the database enforces access even if the API is bypassed ──
  describe("database-level enforcement", () => {
    const count = (who: string | null, sql: string) =>
      asUser(pool, who, async (c) => Number((await c.query(sql)).rows[0].count));

    it("returns no rows at all without a user context", async () => {
      assert.equal(await count(null, "SELECT count(*) FROM visits"), 0);
      assert.equal(await count(null, "SELECT count(*) FROM patients"), 0);
      assert.equal(await count(null, "SELECT count(*) FROM claims"), 0);
    });

    it("limits a raw SELECT * to the user's own rows", async () => {
      const all = Number((await pool.query("SELECT count(*) FROM visits")).rows[0].count);
      const nurse = await count(seed.users.nurseKavya, "SELECT count(*) FROM visits");
      assert.ok(nurse > 0 && nurse < all);
    });

    it("never exposes password hashes or sessions to the portal role", async () => {
      await assert.rejects(asUser(pool, seed.users.adminSam, (c) => c.query("SELECT password_hash FROM users")), /permission denied/);
      await assert.rejects(asUser(pool, seed.users.adminSam, (c) => c.query("SELECT * FROM sessions")), /permission denied/);
    });

    it("blocks the portal role from rewriting the ledger", async () => {
      await assert.rejects(asUser(pool, seed.users.adminSam, (c) => c.query("UPDATE ledger_entries SET actor = 'x'")), /permission denied/);
      await assert.rejects(asUser(pool, seed.users.adminSam, (c) => c.query("DELETE FROM ledger_entries")), /permission denied/);
    });

    it("can't spoof another user by setting a role directly", async () => {
      // Role comes from the users table, so setting app.role does nothing.
      const n = await asUser(pool, seed.users.patientAsha, async (c) => {
        await c.query("SELECT set_config('app.role', 'admin', true)");
        return Number((await c.query("SELECT count(*) FROM visits")).rows[0].count);
      });
      const own = Number((await pool.query("SELECT count(*) FROM visits WHERE patient_id = $1", [seed.patients.asha])).rows[0].count);
      assert.equal(n, own);
    });
  });

  // ── HTTP hardening baseline ───────────────────────────────────────────────
  describe("HTTP hardening", () => {
    it("sends a strict CSP and anti-framing headers", async () => {
      const res = await fetch(base + "/");
      assert.match(res.headers.get("content-security-policy")!, /script-src 'self'/);
      assert.match(res.headers.get("content-security-policy")!, /frame-ancestors 'none'/);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    });

    it("rejects state-changing requests that aren't JSON (form-based CSRF)", async () => {
      const r = await call("POST", "/api/break-glass", {
        as: "drAnand", body: "mrn=MRN-1004&reason=aaaaaaaaaaaaaaaaaaaaaaaa", headers: { "content-type": "application/x-www-form-urlencoded" },
      });
      assert.equal(r.status, 415);
    });

    it("rejects state-changing requests from another origin", async () => {
      const r = await call("POST", "/api/break-glass", {
        as: "drAnand", body: { mrn: "MRN-1004", reason: "aaaaaaaaaaaaaaaaaaaaaaaa" }, headers: { origin: "https://evil.example" },
      });
      assert.equal(r.status, 403);
    });

    it("doesn't serve files outside the allow-list", async () => {
      assert.equal((await fetch(base + "/../package.json")).status, 404);
      assert.equal((await fetch(base + "/%2e%2e/keys/checkpoint.key.pem")).status, 404);
    });
  });
});
