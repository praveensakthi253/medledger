import { generateKeyPairSync } from "node:crypto";
import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { canonicalize } from "../src/canonical.ts";
import { entryHash } from "../src/crypto.ts";
import { Ledger, verifyChain } from "../src/ledger.ts";
import { MemoryStore } from "../src/memory-store.ts";
import type { EntryInput } from "../src/types.ts";

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const attacker = generateKeyPairSync("ed25519");

const visit = (n: number): EntryInput => ({
  kind: "visit.created",
  actor: "user:dr-anand",
  subject: `patient:P-${1000 + n}`,
  payload: { visitId: `V-${n}`, department: "cardiology", icd10: ["I10"] },
});

let store: MemoryStore;
let ledger: Ledger;
let clock: number;

beforeEach(() => {
  store = new MemoryStore();
  clock = Date.parse("2026-01-01T09:00:00Z");
  ledger = new Ledger(store, {
    signingKey: privateKey,
    signingPublicKey: publicKey,
    now: () => new Date((clock += 1000)),
  });
});

async function seed(n: number) {
  for (let i = 1; i <= n; i++) await ledger.append(visit(i));
}

const verify = async () => verifyChain(await store.range(1), await store.checkpoints(), [publicKey]);
const codes = (r: Awaited<ReturnType<typeof verify>>) => r.issues.map((i) => `${i.code}@${i.seq}`);

describe("canonicalize", () => {
  it("is independent of key order", () => {
    assert.equal(canonicalize({ b: 1, a: { d: 2, c: 3 } }), canonicalize({ a: { c: 3, d: 2 }, b: 1 }));
  });
  it("rejects values JSON would silently change", () => {
    assert.throws(() => canonicalize({ a: undefined }));
    assert.throws(() => canonicalize({ a: NaN }));
  });
});

describe("append", () => {
  it("links entries into a chain starting at genesis", async () => {
    await seed(3);
    const [a, b, c] = store.entries;
    assert.equal(a.seq, 1);
    assert.equal(a.prevHash, "0".repeat(64));
    assert.equal(b.prevHash, a.hash);
    assert.equal(c.prevHash, b.hash);
  });

  it("serializes concurrent appends without forking the chain", async () => {
    await Promise.all(Array.from({ length: 50 }, (_, i) => ledger.append(visit(i))));
    assert.deepEqual(store.entries.map((e) => e.seq), Array.from({ length: 50 }, (_, i) => i + 1));
    assert.ok((await verify()).ok);
  });

  it("does not let caller mutations after append change the stored entry", async () => {
    const input = visit(1);
    await ledger.append(input);
    input.payload.department = "oncology";
    assert.ok((await verify()).ok);
  });

  it("keeps timestamps monotonic if the clock goes backwards", async () => {
    await ledger.append(visit(1));
    clock -= 60_000;
    await ledger.append(visit(2));
    assert.ok(store.entries[1].ts >= store.entries[0].ts);
  });

  it("rejects entries without an actor", async () => {
    await assert.rejects(ledger.append({ ...visit(1), actor: " " }));
  });
});

describe("verifyChain", () => {
  it("passes an untouched ledger", async () => {
    await seed(5);
    await ledger.checkpoint();
    const r = await verify();
    assert.ok(r.ok, JSON.stringify(r.issues));
    assert.equal(r.anchoredThrough, 5);
  });

  it("detects an edited payload (e.g. a billing amount changed)", async () => {
    await seed(5);
    store.entries[2].payload.department = "dermatology";
    assert.deepEqual(codes(await verify()), ["hash_mismatch@3"]);
  });

  it("detects an edited actor (covering up who accessed a record)", async () => {
    await seed(3);
    store.entries[1].actor = "user:someone-else";
    assert.deepEqual(codes(await verify()), ["hash_mismatch@2"]);
  });

  it("detects a deleted row in the middle", async () => {
    await seed(5);
    store.entries.splice(2, 1);
    assert.deepEqual(codes(await verify()), ["seq_gap@4", "prev_hash_mismatch@4"]);
  });

  it("detects an edit whose hash was recomputed (but not the rest of the chain)", async () => {
    await seed(4);
    const e = store.entries[1];
    e.payload.department = "dermatology";
    const { hash: _old, ...rest } = e;
    e.hash = entryHash(rest);
    assert.deepEqual(codes(await verify()), ["prev_hash_mismatch@3"]);
  });

  it("detects a full rewrite of history via the signed checkpoint", async () => {
    await seed(4);
    await ledger.checkpoint();
    // Attacker with DB access rewrites entry 2 and re-hashes everything after it.
    store.entries[1].payload.department = "dermatology";
    for (let i = 1; i < store.entries.length; i++) {
      const e = store.entries[i];
      e.prevHash = store.entries[i - 1].hash;
      const { hash: _old, ...rest } = e;
      e.hash = entryHash(rest);
    }
    assert.deepEqual(codes(await verify()), ["checkpoint_hash_mismatch@4"]);
  });

  it("detects entries chopped off the end", async () => {
    await seed(5);
    await ledger.checkpoint();
    store.entries.splice(3);
    assert.deepEqual(codes(await verify()), ["checkpoint_beyond_head@5"]);
  });

  it("rejects a forged checkpoint signed with the attacker's own key", async () => {
    await seed(2);
    const forger = new Ledger(store, { signingKey: attacker.privateKey, signingPublicKey: attacker.publicKey });
    await forger.checkpoint();
    assert.deepEqual(codes(await verify()), ["checkpoint_unknown_key@2"]);
  });

  it("rejects a checkpoint whose signed fields were altered", async () => {
    await seed(3);
    await ledger.checkpoint();
    store.cps[0].seq = 2;
    store.cps[0].hash = store.entries[1].hash;
    assert.deepEqual(codes(await verify()), ["checkpoint_bad_signature@2"]);
  });

  it("detects reordered entries", async () => {
    await seed(4);
    [store.entries[1], store.entries[2]] = [store.entries[2], store.entries[1]];
    const r = await verify();
    assert.equal(r.ok, false);
    assert.ok(codes(r).some((c) => c.startsWith("seq_gap")));
  });
});
