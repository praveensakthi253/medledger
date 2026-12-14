export const GENESIS_HASH = "0".repeat(64);

/** What a caller supplies when appending an event. */
export interface EventInput {
  /** Event type, free-form but stable, e.g. "record.read" or "config.changed". */
  kind: string;
  /** Who caused it, e.g. "user:42" or "service:billing". */
  actor: string;
  /** What it acted on, e.g. "patient:1042" or "invoice:88". */
  subject: string;
  /** Details. Must be JSON-serialisable; keep sensitive values as digests. */
  payload?: Record<string, unknown>;
}

/** A stored, hash-linked event. */
export interface AuditEvent extends Required<EventInput> {
  stream: string;
  seq: number;
  ts: string;
  prevHash: string;
  hash: string;
}

/** A signed statement that `stream` reached `hash` at seq `seq`. */
export interface Checkpoint {
  stream: string;
  seq: number;
  hash: string;
  ts: string;
  keyId: string;
  /** Base64 Ed25519 signature over the canonical checkpoint message. */
  signature: string;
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
  stream: string;
  eventsChecked: number;
  checkpointsChecked: number;
  /** Highest seq anchored by a valid, matching checkpoint. */
  anchoredThrough: number;
  issues: Issue[];
}
