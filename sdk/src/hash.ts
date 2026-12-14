import { sign, verify, type KeyObject } from "node:crypto";
// Shared core with the reference ledger: deterministic JSON and SHA-256.
import { canonicalize } from "../../src/canonical.ts";
import { keyIdOf, sha256Hex } from "../../src/crypto.ts";
import type { AuditEvent, Checkpoint } from "./types.ts";

export { keyIdOf, sha256Hex };

/**
 * Hash of an event. The input includes `stream`, so an event can't be moved from
 * one tenant's chain to another's without breaking its hash.
 */
export function eventHash(e: Omit<AuditEvent, "hash">): string {
  return sha256Hex(
    canonicalize({
      stream: e.stream,
      seq: e.seq,
      ts: e.ts,
      kind: e.kind,
      actor: e.actor,
      subject: e.subject,
      payload: e.payload,
      prevHash: e.prevHash,
    }),
  );
}

/** The exact bytes a checkpoint signature covers. Exposed so a signer (KMS/HSM) can sign them. */
export function checkpointMessage(cp: Omit<Checkpoint, "signature">): Buffer {
  return Buffer.from(canonicalize({ stream: cp.stream, seq: cp.seq, hash: cp.hash, ts: cp.ts, keyId: cp.keyId }), "utf8");
}

export function signCheckpoint(cp: Omit<Checkpoint, "signature">, privateKey: KeyObject): Checkpoint {
  return { ...cp, signature: sign(null, checkpointMessage(cp), privateKey).toString("base64") };
}

export function verifyCheckpointSignature(cp: Checkpoint, publicKey: KeyObject): boolean {
  try {
    return verify(null, checkpointMessage(cp), publicKey, Buffer.from(cp.signature, "base64"));
  } catch {
    return false;
  }
}
