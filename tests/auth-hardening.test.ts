// 2FA (TOTP), session idle timeout, and per-IP login throttling.
// Skipped unless TEST_DATABASE_URL is set. Part of `npm run test:db`.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { Dlp } from "../src/dlp/engine.ts";
import { Ledger } from "../src/ledger.ts";
import { PgStore } from "../src/pg-store.ts";
import { totpAt } from "../src/portal/totp.ts";
import { createPortalServer } from "../src/portal/server.ts";
import type { PortalDeps } from "../src/portal/routes.ts";
import { DEMO_PASSWORD, DEMO_USERS, seedPortal } from "../scripts/seed-portal.ts";

const url = process.env.TEST_DATABASE_URL;

describe("auth hardening", { skip: !url && "set TEST_DATABASE_URL to run" }, () => {
  let pool: pg.Pool;
  let ledger: Ledger;
  const servers: Server[] = [];

  before(async () => {
    assert.ok(new URL(url!).pathname.slice(1).endsWith("_test"), "db name must end in _test");
    pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query(readFileSync("db/schema.sql", "utf8"));
    await pool.query(readFileSync("db/portal.sql", "utf8"));
    await seedPortal(pool);
    ledger = new Ledger(new PgStore(pool));
  });
  after(async () => {
    await Promise.all(servers.map((s) => new Promise((r) => s.close(r))));
    await pool?.end();
  });

  async function startServer(extra: Partial<PortalDeps> = {}): Promise<string> {
    const server = createPortalServer({
      pool, ledger, cookieSecure: false, sessionTtlSeconds: 3600, trustedKeys: [], dlp: new Dlp(pool, ledger), ...extra,
    });
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  }

  const call = async (base: string, path: string, body?: unknown, cookie?: string) => {
    const res = await fetch(base + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { ...(body !== undefined ? { "content-type": "application/json" } : {}), ...(cookie ? { cookie } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, body: text ? JSON.parse(text) : null, cookie: res.headers.get("set-cookie")?.split(";")[0] };
  };

  describe("TOTP two-factor", () => {
    it("enrols, then requires a valid code at login", async () => {
      const base = await startServer();
      // Dr. Meera signs in (no 2FA yet) and enrols.
      const first = await call(base, "/api/login", { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD });
      assert.equal(first.status, 200);
      const setup = await call(base, "/api/2fa/setup", {}, first.cookie);
      assert.match(setup.body.secret, /^[A-Z2-7]+$/);
      assert.match(setup.body.otpauthUri, /^otpauth:\/\/totp\//);

      const enable = await call(base, "/api/2fa/enable", { code: totpAt(setup.body.secret, Date.now()) }, first.cookie);
      assert.equal(enable.status, 200);

      // Now a password-only login is refused...
      const noCode = await call(base, "/api/login", { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD });
      assert.equal(noCode.status, 401);
      assert.match(noCode.body.error, /two-factor/);

      // ...a wrong code is refused...
      const bad = await call(base, "/api/login", { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD, totpCode: "000000" });
      assert.equal(bad.status, 401);

      // ...and the right code works.
      const good = await call(base, "/api/login", { email: DEMO_USERS.drMeera.email, password: DEMO_PASSWORD, totpCode: totpAt(setup.body.secret, Date.now()) });
      assert.equal(good.status, 200);
    });

    it("leaves accounts without 2FA unaffected", async () => {
      const base = await startServer();
      const r = await call(base, "/api/login", { email: DEMO_USERS.billingRavi.email, password: DEMO_PASSWORD });
      assert.equal(r.status, 200);
    });
  });

  describe("session idle timeout", () => {
    it("rejects a session idle beyond the window", async () => {
      const base = await startServer({ sessionIdleSeconds: 1 });
      const login = await call(base, "/api/login", { email: DEMO_USERS.adminSam.email, password: DEMO_PASSWORD });
      assert.equal(login.status, 200);
      assert.equal((await call(base, "/api/me", undefined, login.cookie)).status, 200);
      // Simulate inactivity by backdating last_seen past the idle window.
      await pool.query("UPDATE sessions SET last_seen_at = now() - interval '1 hour'");
      assert.equal((await call(base, "/api/me", undefined, login.cookie)).status, 401);
    });
  });

  describe("per-IP login throttle", () => {
    it("blocks further sign-ins from an IP after repeated failures, even with a valid password", async () => {
      const base = await startServer({ loginIpLimit: { maxFailures: 3, windowMinutes: 15 } });
      for (let i = 0; i < 3; i++) {
        assert.equal((await call(base, "/api/login", { email: DEMO_USERS.patientVikram.email, password: "wrong" })).status, 401);
      }
      const blocked = await call(base, "/api/login", { email: DEMO_USERS.patientVikram.email, password: DEMO_PASSWORD });
      assert.equal(blocked.status, 429);
      assert.match(blocked.body.error, /too many failed sign-ins/);
    });
  });
});
