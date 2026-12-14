import type { KeyObject } from "node:crypto";
import { eventHash, keyIdOf, verifyCheckpointSignature } from "./hash.ts";
import { GENESIS_HASH, type AuditEvent, type Checkpoint, type Issue, type VerifyReport } from "./types.ts";

/**
 * Verifies one stream's chain against its signed checkpoints. Detects edited,
 * deleted, reordered or appended-over events, a fully rewritten chain, and
 * truncation (a checkpoint pointing past the current head).
 */
export function verifyStream(
  stream: string,
  events: AuditEvent[],
  checkpoints: Checkpoint[],
  trustedKeys: KeyObject[],
): VerifyReport {
  const issues: Issue[] = [];
  const bySeq = new Map<number, AuditEvent>();
  let prev: AuditEvent | null = null;

  for (const e of events) {
    const expectedSeq = prev ? prev.seq + 1 : 1;
    if (e.seq !== expectedSeq) issues.push({ code: "seq_gap", seq: e.seq, detail: `expected seq ${expectedSeq}, found ${e.seq}` });
    const expectedPrev = prev ? prev.hash : GENESIS_HASH;
    if (e.prevHash !== expectedPrev) issues.push({ code: "prev_hash_mismatch", seq: e.seq, detail: "prevHash does not match the previous event" });
    const { hash, ...rest } = e;
    if (eventHash(rest) !== hash) issues.push({ code: "hash_mismatch", seq: e.seq, detail: "stored hash does not match content (event was modified)" });
    if (prev && e.ts < prev.ts) issues.push({ code: "time_went_backwards", seq: e.seq, detail: `${e.ts} is before ${prev.ts}` });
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
      issues.push({ code: "checkpoint_beyond_head", seq: cp.seq, detail: `checkpoint covers seq ${cp.seq} but chain ends at ${headSeq} (events were removed)` });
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
  return { ok: issues.length === 0, stream, eventsChecked: events.length, checkpointsChecked: checkpoints.length, anchoredThrough, issues };
}
