import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import { canonicalize } from "./canonical.ts";
import type { Checkpoint, Entry } from "./types.ts";

export function sha256Hex(data: string): string {
  return createHash("sha256").update(data, "utf8").digest("hex");
}

/** The hash covers every field except the hash itself. */
export function entryHash(e: Omit<Entry, "hash">): string {
  return sha256Hex(
    canonicalize({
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

function checkpointMessage(cp: Omit<Checkpoint, "signature">): Buffer {
  return Buffer.from(canonicalize({ seq: cp.seq, hash: cp.hash, ts: cp.ts, keyId: cp.keyId }), "utf8");
}

export function signCheckpoint(cp: Omit<Checkpoint, "signature">, privateKey: KeyObject): Checkpoint {
  const signature = sign(null, checkpointMessage(cp), privateKey).toString("base64");
  return { ...cp, signature };
}

export function verifyCheckpointSignature(cp: Checkpoint, publicKey: KeyObject): boolean {
  try {
    return verify(null, checkpointMessage(cp), publicKey, Buffer.from(cp.signature, "base64"));
  } catch {
    return false;
  }
}

export function loadPrivateKey(pem: string): KeyObject {
  return createPrivateKey(pem);
}

export function loadPublicKey(pem: string): KeyObject {
  return createPublicKey(pem);
}

/** Short, stable key identifier: first 16 hex chars of sha256(SPKI DER). */
export function keyIdOf(publicKey: KeyObject): string {
  const der = publicKey.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex").slice(0, 16);
}
