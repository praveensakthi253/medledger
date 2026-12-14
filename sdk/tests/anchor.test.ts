// External anchoring + signer abstraction. Skipped unless TEST_DATABASE_URL is set.
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import pg from "pg";
import { AuditKit } from "../src/kit.ts";
import { FileCheckpointSink, readAnchoredCheckpoints, reconcileAnchors } from "../src/anchor.ts";
import { LocalKeySigner } from "../src/signer.ts";

const url = process.env.TEST_DATABASE_URL;
const { privateKey, publicKey } = generateKeyPairSync("ed25519");

describe("external anchoring and signer abstraction", { skip: !url && "set TEST_DATABASE_URL to run" }, () => {
  let pool: pg.Pool;
  let dir: string;
  let anchorPath: string;
  let kit: AuditKit;

  before(async () => {
    assert.ok(new URL(url!).pathname.slice(1).endsWith("_test"), "db name must end in _test");
    pool = new pg.Pool({ connectionString: url });
    await pool.query("DROP SCHEMA IF EXISTS public CASCADE; CREATE SCHEMA public;");
    await pool.query(readFileSync("sdk/schema.sql", "utf8"));
    dir = mkdtempSync(join(tmpdir(), "anchor-"));
    anchorPath = join(dir, "checkpoints.jsonl");
    kit = new AuditKit(pool, { signingKey: privateKey, signingPublicKey: publicKey, checkpointSink: new FileCheckpointSink(anchorPath) });
  });
  after(async () => await pool?.end());

  it("mirrors each checkpoint to the anchor file", async () => {
    for (let i = 1; i <= 3; i++) await kit.append("s1", { kind: "x", actor: "a", subject: "b" });
    const cp1 = await kit.checkpoint("s1");
    await kit.append("s1", { kind: "x", actor: "a", subject: "b" });
    const cp2 = await kit.checkpoint("s1");

    const anchored = await readAnchoredCheckpoints(anchorPath);
    assert.equal(anchored.length, 2);
    assert.deepEqual(anchored.map((c) => c.seq), [cp1!.seq, cp2!.seq]);
    assert.equal(anchored[0].signature, cp1!.signature);
  });

  it("reconciles clean when the DB still has every anchored checkpoint", async () => {
    const r = reconcileAnchors(await kit.store.checkpoints("s1"), await readAnchoredCheckpoints(anchorPath));
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(r.anchoredCount, 2);
  });

  it("detects checkpoints deleted from the DB (rollback attempt)", async () => {
    // An admin disables the trigger and deletes a checkpoint from the database...
    await pool.query("ALTER TABLE audit_checkpoints DISABLE TRIGGER USER");
    await pool.query("DELETE FROM audit_checkpoints WHERE stream = 's1' AND seq = (SELECT max(seq) FROM audit_checkpoints WHERE stream = 's1')");
    await pool.query("ALTER TABLE audit_checkpoints ENABLE TRIGGER USER");
    // ...but the external anchor still has it, so reconciliation flags the gap.
    const r = reconcileAnchors(await kit.store.checkpoints("s1"), await readAnchoredCheckpoints(anchorPath));
    assert.equal(r.ok, false);
    assert.equal(r.missingFromDb.length, 1);
  });

  it("detects an altered DB checkpoint", async () => {
    const anchored = await readAnchoredCheckpoints(anchorPath);
    const dbCopy = anchored.map((c, i) => (i === 0 ? { ...c, signature: "AAAA" } : c));
    const r = reconcileAnchors(dbCopy, anchored);
    assert.equal(r.mismatched.length, 1);
  });

  it("works with an explicit signer that verifies against the same public key", async () => {
    const signed = new AuditKit(pool, { signer: new LocalKeySigner(privateKey, publicKey), signingPublicKey: publicKey });
    await signed.append("s2", { kind: "x", actor: "a", subject: "b" });
    await signed.checkpoint("s2");
    const r = await signed.verify("s2");
    assert.ok(r.ok, JSON.stringify(r.issues));
    assert.equal(r.anchoredThrough, 1);
  });
});
