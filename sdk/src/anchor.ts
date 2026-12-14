import { appendFile, readFile } from "node:fs/promises";
import type { Checkpoint } from "./types.ts";

/**
 * A place to mirror each signed checkpoint OUTSIDE the primary database, so that
 * deleting or rewriting checkpoints in the database is detectable. The strongest
 * guarantee ("an admin can't roll back history") needs the anchor to be somewhere
 * the database admin can't also erase: write-once object storage (S3 Object Lock),
 * a separate account, a transparency log, or a timestamping authority.
 */
export interface CheckpointSink {
  write(cp: Checkpoint): Promise<void>;
}

/** Appends each checkpoint as one JSON line. Point this at write-once storage in production. */
export class FileCheckpointSink implements CheckpointSink {
  private readonly path: string;
  constructor(path: string) {
    this.path = path;
  }
  async write(cp: Checkpoint): Promise<void> {
    await appendFile(this.path, JSON.stringify(cp) + "\n", "utf8");
  }
}

/** Fans a checkpoint out to several sinks (e.g. local file + object storage). */
export class MultiSink implements CheckpointSink {
  private readonly sinks: CheckpointSink[];
  constructor(...sinks: CheckpointSink[]) {
    this.sinks = sinks;
  }
  async write(cp: Checkpoint): Promise<void> {
    await Promise.all(this.sinks.map((s) => s.write(cp)));
  }
}

export async function readAnchoredCheckpoints(path: string): Promise<Checkpoint[]> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch {
    return [];
  }
  return text.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Checkpoint);
}

export interface AnchorReconciliation {
  ok: boolean;
  anchoredCount: number;
  /** Anchored checkpoints that are no longer present (identically) in the database — a rollback signal. */
  missingFromDb: { stream: string; seq: number }[];
  /** Anchored checkpoints whose DB copy exists at the same (stream, seq) but differs — tampering. */
  mismatched: { stream: string; seq: number }[];
}

const key = (cp: { stream: string; seq: number }) => `${cp.stream}#${cp.seq}`;
const identical = (a: Checkpoint, b: Checkpoint) =>
  a.hash === b.hash && a.ts === b.ts && a.keyId === b.keyId && a.signature === b.signature;

/**
 * Checks that every anchored checkpoint still exists, unchanged, in the database.
 * Anything anchored but now missing or altered in the DB means checkpoints were
 * deleted or rewritten — exactly what an admin would do to hide a rolled-back chain.
 */
export function reconcileAnchors(dbCheckpoints: Checkpoint[], anchored: Checkpoint[]): AnchorReconciliation {
  const db = new Map(dbCheckpoints.map((cp) => [key(cp), cp]));
  const missingFromDb: { stream: string; seq: number }[] = [];
  const mismatched: { stream: string; seq: number }[] = [];
  for (const cp of anchored) {
    const found = db.get(key(cp));
    if (!found) missingFromDb.push({ stream: cp.stream, seq: cp.seq });
    else if (!identical(found, cp)) mismatched.push({ stream: cp.stream, seq: cp.seq });
  }
  return { ok: missingFromDb.length === 0 && mismatched.length === 0, anchoredCount: anchored.length, missingFromDb, mismatched };
}
