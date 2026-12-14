export const GENESIS_HASH = "0".repeat(64);

/** What kind of event an entry records. */
export type EntryKind =
  | "visit.created"
  | "visit.amended"
  | "claim.submitted"
  | "claim.adjusted"
  | "record.read"
  | "record.exported"
  | "access.break_glass"
  | "access.assignment_added"
  | "access.assignment_removed"
  | "auth.login"
  | "auth.login_failed"
  | "dlp.alert"
  | "dlp.blocked"
  | "dlp.anomaly";

/** What a caller supplies when appending. */
export interface EntryInput {
  kind: EntryKind;
  /** Who did it, e.g. "user:dr-anand" or "service:billing-sync". */
  actor: string;
  /** What it was done to, e.g. "patient:P-1042" or "claim:C-88". */
  subject: string;
  /** Event details. Keep PHI out where possible: store IDs and digests, not notes. */
  payload: Record<string, unknown>;
}

/** A stored, hash-linked entry. */
export interface Entry extends EntryInput {
  seq: number;
  /** ISO-8601 timestamp, set by the ledger. */
  ts: string;
  prevHash: string;
  hash: string;
}

/** A signed statement that entry `seq` had hash `hash` at time `ts`. */
export interface Checkpoint {
  seq: number;
  hash: string;
  ts: string;
  keyId: string;
  /** Base64 Ed25519 signature over canonical({seq, hash, ts, keyId}). */
  signature: string;
}

export interface LedgerStore {
  /**
   * Runs fn with appends serialized, so two writers can't both extend the same head.
   * fn must write through the `insert` it is given, which belongs to the locked transaction.
   */
  withAppendLock<T>(fn: (head: Entry | null, insert: (entry: Entry) => Promise<void>) => Promise<T>): Promise<T>;
  /** Entries with seq in [from, to], ascending. */
  range(from: number, to?: number): Promise<Entry[]>;
  head(): Promise<Entry | null>;
  insertCheckpoint(cp: Checkpoint): Promise<void>;
  checkpoints(): Promise<Checkpoint[]>;
}
