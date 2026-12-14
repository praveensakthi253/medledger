import type { KeyObject } from "node:crypto";
import { eventHash, keyIdOf, signCheckpoint } from "./hash.ts";
import { PgAuditStore } from "./store.ts";
import { verifyStream } from "./verify.ts";
import { GENESIS_HASH, type AuditEvent, type Checkpoint, type EventInput, type VerifyReport } from "./types.ts";

export interface AuditKitOptions {
  /** Ed25519 private key that signs checkpoints. Keep it out of the database (KMS/HSM/env). */
  signingKey?: KeyObject;
  signingPublicKey?: KeyObject;
  /** Public keys accepted when verifying (defaults to [signingPublicKey]). Supports key rotation. */
  trustedKeys?: KeyObject[];
  now?: () => Date;
}

const STREAM_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;

/**
 * The MedLedger Audit Kit's public surface. Give it a Postgres pool and (to sign
 * checkpoints) an Ed25519 key, then append events, checkpoint and verify — per
 * stream, where a stream is usually one tenant or one record type.
 *
 *   const kit = new AuditKit(pool, { signingKey, signingPublicKey });
 *   await kit.append("tenant-42", { kind: "record.read", actor: "user:7", subject: "patient:9" });
 *   await kit.checkpoint("tenant-42");
 *   const report = await kit.verify("tenant-42");  // report.ok === true
 */
export class AuditKit {
  readonly store: PgAuditStore;
  private readonly opts: AuditKitOptions;
  private readonly now: () => Date;

  constructor(pool: ConstructorParameters<typeof PgAuditStore>[0], opts: AuditKitOptions = {}) {
    this.store = new PgAuditStore(pool);
    this.opts = opts;
    this.now = opts.now ?? (() => new Date());
  }

  private assertStream(stream: string): void {
    if (!STREAM_RE.test(stream)) throw new Error("invalid stream name");
  }

  /** Appends one event to a stream and returns the stored, hash-linked event. */
  async append(stream: string, input: EventInput): Promise<AuditEvent> {
    this.assertStream(stream);
    if (!input.actor?.trim()) throw new Error("actor is required");
    if (!input.subject?.trim()) throw new Error("subject is required");
    if (!input.kind?.trim()) throw new Error("kind is required");
    const payload = input.payload ?? {};
    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) throw new Error("payload must be an object");

    return this.store.withStreamLock(stream, async (head, insert) => {
      const nowIso = this.now().toISOString();
      // Never let a stream's timestamps go backwards, even if the host clock does.
      const ts = head && head.ts > nowIso ? head.ts : nowIso;
      const base = {
        stream,
        seq: head ? head.seq + 1 : 1,
        ts,
        kind: input.kind,
        actor: input.actor,
        subject: input.subject,
        payload: structuredClone(payload),
        prevHash: head ? head.hash : GENESIS_HASH,
      };
      const event: AuditEvent = { ...base, hash: eventHash(base) };
      await insert(event);
      return event;
    });
  }

  /** Signs the current head of a stream. Run on a schedule and copy checkpoints off-box. */
  async checkpoint(stream: string): Promise<Checkpoint | null> {
    this.assertStream(stream);
    const { signingKey, signingPublicKey } = this.opts;
    if (!signingKey || !signingPublicKey) throw new Error("checkpoint() needs signingKey and signingPublicKey");
    const head = await this.store.head(stream);
    if (!head) return null;
    const cp = signCheckpoint(
      { stream, seq: head.seq, hash: head.hash, ts: this.now().toISOString(), keyId: keyIdOf(signingPublicKey) },
      signingKey,
    );
    await this.store.insertCheckpoint(cp);
    return cp;
  }

  /** Walks a stream's chain and its checkpoints, reporting any tampering. */
  async verify(stream: string): Promise<VerifyReport> {
    this.assertStream(stream);
    const trusted = this.opts.trustedKeys ?? (this.opts.signingPublicKey ? [this.opts.signingPublicKey] : []);
    const [events, checkpoints] = await Promise.all([this.store.events(stream), this.store.checkpoints(stream)]);
    return verifyStream(stream, events, checkpoints, trusted);
  }

  /** Reads a stream's events (for display or export). */
  events(stream: string, from?: number, to?: number): Promise<AuditEvent[]> {
    this.assertStream(stream);
    return this.store.events(stream, from, to);
  }
}
