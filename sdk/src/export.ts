import { loadPublicKey } from "../../src/crypto.ts";
import { keyIdOf } from "./hash.ts";
import type { PgAuditStore } from "./store.ts";
import type { AuditEvent, Checkpoint } from "./types.ts";

export const EVIDENCE_FORMAT = "medledger-evidence/1";

/**
 * A self-contained evidence bundle: everything an auditor needs to verify one
 * stream WITHOUT trusting or even contacting the server — the events, the signed
 * checkpoints, and the public key the checkpoints should verify against.
 *
 * The public key is included for convenience, but a careful auditor must confirm
 * its fingerprint (`keyId`) through an independent channel: if they trust the key
 * the server handed them, a malicious server could ship a fresh key pair and
 * re-sign a forged history. The CLI and the browser portal both surface the
 * fingerprint and warn when the key was not supplied out-of-band.
 */
export interface EvidenceBundle {
  format: typeof EVIDENCE_FORMAT;
  stream: string;
  exportedAt: string;
  /** SHA-256 fingerprint (first 16 hex) of the public key — confirm this out of band. */
  keyId: string;
  publicKeyPem: string;
  events: AuditEvent[];
  checkpoints: Checkpoint[];
}

export function buildEvidenceBundle(
  stream: string,
  events: AuditEvent[],
  checkpoints: Checkpoint[],
  publicKeyPem: string,
  now: () => Date = () => new Date(),
): EvidenceBundle {
  return {
    format: EVIDENCE_FORMAT,
    stream,
    exportedAt: now().toISOString(),
    keyId: keyIdOf(loadPublicKey(publicKeyPem)),
    publicKeyPem: publicKeyPem.trim() + "\n",
    events,
    checkpoints,
  };
}

/** Builds a bundle straight from a store. */
export async function exportStream(store: PgAuditStore, stream: string, publicKeyPem: string): Promise<EvidenceBundle> {
  const [events, checkpoints] = await Promise.all([store.events(stream), store.checkpoints(stream)]);
  return buildEvidenceBundle(stream, events, checkpoints, publicKeyPem);
}
