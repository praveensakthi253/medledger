import type { KeyObject } from "node:crypto";
import { entryHash, keyIdOf, signCheckpoint, verifyCheckpointSignature } from "./crypto.ts";
import { GENESIS_HASH, type Checkpoint, type Entry, type EntryInput, type LedgerStore } from "./types.ts";

export interface LedgerOptions {
  /** Signs checkpoints. Keep it out of the database: env var, KMS or HSM in production. */
  signingKey?: KeyObject;
  signingPublicKey?: KeyObject;
  /** Injectable clock for tests. */
  now?: () => Date;
}

export class Ledger {
  readonly store: LedgerStore;
  private readonly opts: LedgerOptions;

  constructor(store: LedgerStore, opts: LedgerOptions = {}) {
    this.store = store;
    this.opts = opts;
  }

  async append(input: EntryInput): Promise<Entry> {
    validateInput(input);
    return this.store.withAppendLock(async (head, insert) => {
      const now = (this.opts.now ?? (() => new Date()))();
      // Never let time run backwards inside the chain, even if the host clock does.
      const ts = head && head.ts > now.toISOString() ? head.ts : now.toISOString();
      const base = {
        seq: head ? head.seq + 1 : 1,
        ts,
        kind: input.kind,
        actor: input.actor,
        subject: input.subject,
        payload: structuredClone(input.payload),
        prevHash: head ? head.hash : GENESIS_HASH,
      };
      const entry: Entry = { ...base, hash: entryHash(base) };
      await insert(entry);
      return entry;
    });
  }

  /**
   * Signs the current head. Run this on a schedule (e.g. every 5 minutes) and,
   * ideally, copy each checkpoint somewhere the database admin can't write:
   * a separate account, object storage with object lock, or a public log.
   */
  async checkpoint(): Promise<Checkpoint | null> {
    const { signingKey, signingPublicKey } = this.opts;
    if (!signingKey || !signingPublicKey) throw new Error("checkpoint() needs signingKey and signingPublicKey");
    const head = await this.store.head();
    if (!head) return null;
    const cp = signCheckpoint(
      { seq: head.seq, hash: head.hash, ts: (this.opts.now ?? (() => new Date()))().toISOString(), keyId: keyIdOf(signingPublicKey) },
      signingKey,
    );
    await this.store.insertCheckpoint(cp);
    return cp;
  }
}

function validateInput(input: EntryInput): void {
  if (!input.actor?.trim()) throw new Error("actor is required");
  if (!input.subject?.trim()) throw new Error("subject is required");
  if (input.payload === null || typeof input.payload !== "object" || Array.isArray(input.payload)) {
    throw new Error("payload must be an object");
  }
}

export type IssueCode =
  | "seq_gap"
  | "prev_hash_mismatch"
  | "hash_mismatch"
  | "time_went_backwards"
  | "checkpoint_bad_signature"
  | "checkpoint_unknown_key"
  | "checkpoint_hash_mismatch"
  | "checkpoint_beyond_head";

export interface Issue {
  code: IssueCode;
  seq: number;
  detail: string;
}

export interface VerifyReport {
  ok: boolean;
  entriesChecked: number;
  checkpointsChecked: number;
  /** Highest seq covered by a valid, matching checkpoint: everything up to here is anchored. */
  anchoredThrough: number;
  issues: Issue[];
}

/**
 * Checks a full chain. Detects:
 *  - edited rows (hash no longer matches content),
 *  - deleted or reordered rows (seq gaps, broken prev links),
 *  - a whole chain rewritten with fresh hashes (signed checkpoints stop matching),
 *  - rows chopped off the end (a checkpoint points past the head).
 */
export function verifyChain(entries: Entry[], checkpoints: Checkpoint[], trustedKeys: KeyObject[]): VerifyReport {
  const issues: Issue[] = [];
  const bySeq = new Map<number, Entry>();
  let prev: Entry | null = null;

  for (const e of entries) {
    const expectedSeq: number = prev ? prev.seq + 1 : 1;
    if (e.seq !== expectedSeq) {
      issues.push({ code: "seq_gap", seq: e.seq, detail: `expected seq ${expectedSeq}, found ${e.seq}` });
    }
    const expectedPrev = prev ? prev.hash : GENESIS_HASH;
    if (e.prevHash !== expectedPrev) {
      issues.push({ code: "prev_hash_mismatch", seq: e.seq, detail: "prevHash does not match the previous entry's hash" });
    }
    const { hash, ...rest } = e;
    if (entryHash(rest) !== hash) {
      issues.push({ code: "hash_mismatch", seq: e.seq, detail: "stored hash does not match entry content (entry was modified)" });
    }
    if (prev && e.ts < prev.ts) {
      issues.push({ code: "time_went_backwards", seq: e.seq, detail: `${e.ts} is before ${prev.ts}` });
    }
    bySeq.set(e.seq, e);
    prev = e;
  }

  const keys = new Map(trustedKeys.map((k) => [keyIdOf(k), k]));
  const headSeq = prev?.seq ?? 0;
  let anchoredThrough = 0;

  for (const cp of checkpoints) {
    const key = keys.get(cp.keyId);
    if (!key) {
      issues.push({ code: "checkpoint_unknown_key", seq: cp.seq, detail: `checkpoint signed by untrusted key ${cp.keyId}` });
      continue;
    }
    if (!verifyCheckpointSignature(cp, key)) {
      issues.push({ code: "checkpoint_bad_signature", seq: cp.seq, detail: "checkpoint signature is invalid" });
      continue;
    }
    if (cp.seq > headSeq) {
      issues.push({ code: "checkpoint_beyond_head", seq: cp.seq, detail: `checkpoint covers seq ${cp.seq} but chain ends at ${headSeq} (entries were removed)` });
      continue;
    }
    const e = bySeq.get(cp.seq);
    if (!e || e.hash !== cp.hash) {
      issues.push({ code: "checkpoint_hash_mismatch", seq: cp.seq, detail: "signed checkpoint disagrees with the chain (history was rewritten)" });
      continue;
    }
    anchoredThrough = Math.max(anchoredThrough, cp.seq);
  }

  issues.sort((a, b) => a.seq - b.seq);
  return {
    ok: issues.length === 0,
    entriesChecked: entries.length,
    checkpointsChecked: checkpoints.length,
    anchoredThrough,
    issues,
  };
}
