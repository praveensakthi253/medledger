// Audit Kit tests, against a real Postgres. Skipped unless TEST_DATABASE_URL is set
// (db name must end in _test). Run: npm run test:sdk
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { AuditKit } from "../src/kit.ts";
import { eventHash } from "../src/hash.ts";
import { createAuditService } from "../src/service.ts";

const url = process.env.TEST_DATABASE_URL;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const attacker = generateKeyPairSync("ed25519");

describe("Audit Kit", { skip: !url && "set TEST_DATABASE_URL to run" }, () => {
  let pool: pg.Pool;
  let kit: AuditKit;

  before(async () => {
    assert.ok(new URL(url!).pathname.slice(1).endsWith("_test"), "db name must end in _test");
    pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query(readFileSync("sdk/schema.sql", "utf8"));
    kit = new AuditKit(pool, { signingKey: privateKey, signingPublicKey: publicKey });
  });
  after(async () => await pool?.end());

  const ev = (n: number) => ({ kind: "record.read", actor: `user:${n}`, subject: `patient:${n}` });

  describe("append and verify", () => {
    it("builds an independent chain per stream", async () => {
      for (let i = 1; i <= 3; i++) await kit.append("tenant-a", ev(i));
      for (let i = 1; i <= 2; i++) await kit.append("tenant-b", ev(i));
      const a = await kit.events("tenant-a");
      const b = await kit.events("tenant-b");
      assert.deepEqual(a.map((e) => e.seq), [1, 2, 3]);
      assert.deepEqual(b.map((e) => e.seq), [1, 2]);
      assert.equal(a[0].prevHash, "0".repeat(64));
      assert.equal(a[1].prevHash, a[0].hash);
    });

    it("serializes concurrent appends to one stream", async () => {
      await Promise.all(Array.from({ length: 30 }, (_, i) => kit.append("tenant-c", ev(i))));
      assert.deepEqual((await kit.events("tenant-c")).map((e) => e.seq), Array.from({ length: 30 }, (_, i) => i + 1));
      assert.ok((await kit.verify("tenant-c")).ok);
    });

    it("verifies a clean stream and anchors it with a checkpoint", async () => {
      await kit.checkpoint("tenant-a");
      const r = await kit.verify("tenant-a");
      assert.ok(r.ok, JSON.stringify(r.issues));
      assert.equal(r.anchoredThrough, 3);
    });

    it("rejects invalid input and stream names", async () => {
      await assert.rejects(kit.append("tenant-a", { kind: "x", actor: "", subject: "y" }));
      await assert.rejects(kit.append("bad stream!", ev(1)));
    });
  });

  describe("tamper detection", () => {
    before(async () => {
      for (let i = 1; i <= 4; i++) await kit.append("tamper", ev(i));
      await kit.checkpoint("tamper");
    });

    it("detects an edited event", async () => {
      await pool.query("ALTER TABLE audit_events DISABLE TRIGGER USER");
      await pool.query("UPDATE audit_events SET actor = 'user:evil' WHERE stream = 'tamper' AND seq = 2");
      await pool.query("ALTER TABLE audit_events ENABLE TRIGGER USER");
      const r = await kit.verify("tamper");
      assert.equal(r.ok, false);
      assert.ok(r.issues.some((i) => i.code === "hash_mismatch" && i.seq === 2));
    });

    it("rejects a checkpoint forged with another key", async () => {
      const forger = new AuditKit(pool, { signingKey: attacker.privateKey, signingPublicKey: attacker.publicKey });
      await kit.append("forge", ev(1));
      await forger.checkpoint("forge");
      const r = await kit.verify("forge"); // kit trusts only its own key
      assert.ok(r.issues.some((i) => i.code === "checkpoint_unknown_key"));
    });

    it("an event can't be grafted from another stream (stream is in the hash)", async () => {
      await kit.append("graft-src", ev(9));
      const src = (await kit.events("graft-src"))[0];
      // Re-home it to another stream keeping its hash; verify must reject it.
      const { hash, ...rest } = { ...src, stream: "graft-dst" };
      assert.notEqual(eventHash(rest), hash);
    });
  });

  describe("HTTP service", () => {
    let server: Server;
    let base: string;
    const ADMIN = "admin-secret-key";

    before(async () => {
      server = createAuditService({ pool, signingKey: privateKey, signingPublicKey: publicKey, adminKey: ADMIN, rateLimitPerMinute: 10 });
      await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
      base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    });
    after(async () => await new Promise((r) => server.close(r)));

    const call = async (method: string, path: string, key?: string, body?: unknown) => {
      const res = await fetch(base + path, {
        method,
        headers: { ...(key ? { authorization: `Bearer ${key}` } : {}), ...(body ? { "content-type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      return { status: res.status, body: await res.json().catch(() => null) };
    };

    let apiKey = "";
    let apiKey2 = "";

    it("healthz is open", async () => assert.equal((await call("GET", "/healthz")).status, 200));

    it("creates a tenant only with the admin key, and returns the API key once", async () => {
      assert.equal((await call("POST", "/v1/tenants", "wrong", { name: "Acme" })).status, 401);
      const r = await call("POST", "/v1/tenants", ADMIN, { name: "Acme Health" });
      assert.equal(r.status, 201);
      assert.match(r.body.apiKey, /^mlk_/);
      apiKey = r.body.apiKey;
      apiKey2 = (await call("POST", "/v1/tenants", ADMIN, { name: "Beta Clinic" })).body.apiKey;
    });

    it("rejects requests without a valid API key", async () => {
      assert.equal((await call("POST", "/v1/events")).status, 401);
      assert.equal((await call("POST", "/v1/events", "mlk_nope", { kind: "x", actor: "a", subject: "b" })).status, 401);
    });

    it("appends, lists, checkpoints and verifies over HTTP", async () => {
      for (let i = 0; i < 3; i++) {
        const r = await call("POST", "/v1/events", apiKey, { kind: "record.read", actor: "user:1", subject: `patient:${i}` });
        assert.equal(r.status, 201);
        assert.match(r.body.hash, /^[0-9a-f]{64}$/);
      }
      assert.equal((await call("POST", "/v1/checkpoints", apiKey)).status, 201);
      const v = await call("GET", "/v1/verify", apiKey);
      assert.equal(v.body.ok, true);
      assert.equal(v.body.anchoredThrough, 3);
      assert.equal((await call("GET", "/v1/usage", apiKey)).body.events, 3);
    });

    it("keeps tenants isolated: one key never sees another's events", async () => {
      await call("POST", "/v1/events", apiKey2, { kind: "x", actor: "a", subject: "b" });
      const list1 = await call("GET", "/v1/events", apiKey);
      assert.equal(list1.body.stream, (await call("GET", "/v1/usage", apiKey)).body.stream);
      assert.ok(list1.body.events.every((e: { stream: string }) => e.stream !== undefined));
      const list2 = await call("GET", "/v1/events", apiKey2);
      assert.equal(list2.body.events.length, 1);
      assert.notEqual(list1.body.stream, list2.body.stream);
    });

    it("rate-limits per key", async () => {
      // limit is 10/min; this key has already spent several. Burst until limited.
      let limited = false;
      for (let i = 0; i < 15; i++) {
        if ((await call("GET", "/v1/usage", apiKey)).status === 429) {
          limited = true;
          break;
        }
      }
      assert.ok(limited, "expected a 429 within the burst");
    });

    it("validates input and rejects non-JSON", async () => {
      assert.equal((await call("POST", "/v1/events", apiKey2, { kind: "x", actor: "a" })).status, 400);
      const res = await fetch(base + "/v1/events", {
        method: "POST",
        headers: { authorization: `Bearer ${apiKey2}`, "content-type": "text/plain" },
        body: "kind=x",
      });
      assert.equal(res.status, 415);
    });
  });
});
