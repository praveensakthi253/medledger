import type { Pool, PoolClient } from "pg";
import type { Checkpoint, Entry, EntryKind, LedgerStore } from "./types.ts";

// Arbitrary constant: every appender takes this transaction-scoped advisory lock,
// so the read-head-then-insert step can't interleave between app instances.
const APPEND_LOCK_KEY = 7_340_211;

interface EntryRow {
  seq: string;
  ts: string;
  kind: string;
  actor: string;
  subject: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

function toEntry(r: EntryRow): Entry {
  return {
    seq: Number(r.seq),
    ts: r.ts,
    kind: r.kind as EntryKind,
    actor: r.actor,
    subject: r.subject,
    payload: r.payload,
    prevHash: r.prev_hash,
    hash: r.hash,
  };
}

async function insertEntry(client: PoolClient, e: Entry): Promise<void> {
  await client.query(
    `INSERT INTO ledger_entries (seq, ts, kind, actor, subject, payload, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [e.seq, e.ts, e.kind, e.actor, e.subject, JSON.stringify(e.payload), e.prevHash, e.hash],
  );
}

export class PgStore implements LedgerStore {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async withAppendLock<T>(fn: (head: Entry | null, insert: (entry: Entry) => Promise<void>) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock($1)", [APPEND_LOCK_KEY]);
      const { rows } = await client.query<EntryRow>("SELECT * FROM ledger_entries ORDER BY seq DESC LIMIT 1");
      const result = await fn(rows[0] ? toEntry(rows[0]) : null, (e) => insertEntry(client, e));
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async range(from: number, to = Number.MAX_SAFE_INTEGER): Promise<Entry[]> {
    const { rows } = await this.pool.query<EntryRow>(
      "SELECT * FROM ledger_entries WHERE seq BETWEEN $1 AND $2 ORDER BY seq",
      [from, to],
    );
    return rows.map(toEntry);
  }

  async head(): Promise<Entry | null> {
    const { rows } = await this.pool.query<EntryRow>("SELECT * FROM ledger_entries ORDER BY seq DESC LIMIT 1");
    return rows[0] ? toEntry(rows[0]) : null;
  }

  async insertCheckpoint(cp: Checkpoint): Promise<void> {
    await this.pool.query(
      "INSERT INTO ledger_checkpoints (seq, hash, ts, key_id, signature) VALUES ($1, $2, $3, $4, $5)",
      [cp.seq, cp.hash, cp.ts, cp.keyId, cp.signature],
    );
  }

  async checkpoints(): Promise<Checkpoint[]> {
    const { rows } = await this.pool.query<{ seq: string; hash: string; ts: string; key_id: string; signature: string }>(
      "SELECT seq, hash, ts, key_id, signature FROM ledger_checkpoints ORDER BY id",
    );
    return rows.map((r) => ({ seq: Number(r.seq), hash: r.hash, ts: r.ts, keyId: r.key_id, signature: r.signature }));
  }
}
