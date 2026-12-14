// Evidence export + independent verifier. Skipped unless TEST_DATABASE_URL is set.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { loadPublicKey } from "../../src/crypto.ts";
import { AuditKit } from "../src/kit.ts";
import { exportStream } from "../src/export.ts";
import { verifyStream } from "../src/verify.ts";

const run = promisify(execFile);
const url = process.env.TEST_DATABASE_URL;
const CLI = fileURLToPath(new URL("../src/cli/audit-verify.ts", import.meta.url));

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pubPem = publicKey.export({ type: "spki", format: "pem" }) as string;

describe("evidence export + verifier", { skip: !url && "set TEST_DATABASE_URL to run" }, () => {
  let pool: pg.Pool;
  let kit: AuditKit;
  let dir: string;

  before(async () => {
    assert.ok(new URL(url!).pathname.slice(1).endsWith("_test"), "db name must end in _test");
    pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query((await import("node:fs")).readFileSync("sdk/schema.sql", "utf8"));
    kit = new AuditKit(pool, { signingKey: privateKey, signingPublicKey: publicKey });
    for (let i = 1; i <= 5; i++) await kit.append("acme", { kind: "record.read", actor: `user:${i}`, subject: `patient:${i}` });
    await kit.checkpoint("acme");
    dir = mkdtempSync(join(tmpdir(), "mlk-"));
  });
  after(async () => await pool?.end());

  it("builds a self-contained bundle with the key fingerprint", async () => {
    const b = await exportStream(kit.store, "acme", pubPem);
    assert.equal(b.format, "medledger-evidence/1");
    assert.equal(b.events.length, 5);
    assert.equal(b.checkpoints.length, 1);
    assert.match(b.keyId, /^[0-9a-f]{16}$/);
    const r = verifyStream("acme", b.events, b.checkpoints, [loadPublicKey(b.publicKeyPem)]);
    assert.ok(r.ok, JSON.stringify(r.issues));
    assert.equal(r.anchoredThrough, 5);
  });

  it("detects a tampered bundle", async () => {
    const b = await exportStream(kit.store, "acme", pubPem);
    b.events[2].actor = "user:evil";
    const r = verifyStream("acme", b.events, b.checkpoints, [publicKey]);
    assert.equal(r.ok, false);
    assert.ok(r.issues.some((i) => i.code === "hash_mismatch" && i.seq === 3));
  });

  describe("CLI verifier", () => {
    const verify = (args: string[]) => run("node", [CLI, ...args]).then((o) => ({ code: 0, ...o })).catch((e) => ({ code: e.code as number, stdout: e.stdout as string, stderr: e.stderr as string }));

    it("exits 0 and ok with an out-of-band key", async () => {
      const b = await exportStream(kit.store, "acme", pubPem);
      const bundleFile = join(dir, "b.json");
      const pubFile = join(dir, "pub.pem");
      writeFileSync(bundleFile, JSON.stringify(b));
      writeFileSync(pubFile, pubPem);
      const r = await verify([bundleFile, "--pub", pubFile, "--json"]);
      assert.equal(r.code, 0);
      const report = JSON.parse(r.stdout);
      assert.equal(report.ok, true);
      assert.equal(report.keyConfirmed, true);
    });

    it("exits 3 when the key is only from the bundle (not independently confirmed)", async () => {
      const b = await exportStream(kit.store, "acme", pubPem);
      const bundleFile = join(dir, "b2.json");
      writeFileSync(bundleFile, JSON.stringify(b));
      const r = await verify([bundleFile, "--json"]);
      assert.equal(r.code, 3);
      assert.equal(JSON.parse(r.stdout).ok, true);
    });

    it("exits 2 on a tampered bundle", async () => {
      const b = await exportStream(kit.store, "acme", pubPem);
      b.events[1].payload = { injected: true };
      const bundleFile = join(dir, "bad.json");
      const pubFile = join(dir, "pub.pem");
      writeFileSync(bundleFile, JSON.stringify(b));
      writeFileSync(pubFile, pubPem);
      const r = await verify([bundleFile, "--pub", pubFile]);
      assert.equal(r.code, 2);
      assert.match(r.stdout, /TAMPERING DETECTED/);
    });

    it("exits 2 when a supplied key doesn't match the bundle", async () => {
      const other = generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }) as string;
      const b = await exportStream(kit.store, "acme", pubPem);
      const bundleFile = join(dir, "b3.json");
      const pubFile = join(dir, "other.pem");
      writeFileSync(bundleFile, JSON.stringify(b));
      writeFileSync(pubFile, other);
      const r = await verify([bundleFile, "--pub", pubFile]);
      assert.equal(r.code, 2);
    });
  });
});
