import type pg from "pg";
import type { AuditEvent, Checkpoint } from "./types.ts";

interface EventRow {
  stream: string;
  seq: string;
  ts: string;
  kind: string;
  actor: string;
  subject: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

const toEvent = (r: EventRow): AuditEvent => ({
  stream: r.stream,
  seq: Number(r.seq),
  ts: r.ts,
  kind: r.kind,
  actor: r.actor,
  subject: r.subject,
  payload: r.payload,
  prevHash: r.prev_hash,
  hash: r.hash,
});

/** Postgres-backed, multi-stream event store. Each stream is an independent chain. */
export class PgAuditStore {
  private readonly pool: pg.Pool;

  constructor(pool: pg.Pool) {
    this.pool = pool;
  }

  /**
   * Serializes appends per stream with a transaction-scoped advisory lock keyed on
   * the stream name, so two writers can't both extend the same head. Different
   * streams never block each other.
   */
  async withStreamLock<T>(
    stream: string,
    fn: (head: AuditEvent | null, insert: (e: AuditEvent) => Promise<void>) => Promise<T>,
  ): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Two-int advisory lock: a fixed namespace plus a hash of the stream name.
      await client.query("SELECT pg_advisory_xact_lock(732041, hashtext($1))", [stream]);
      const { rows } = await client.query<EventRow>("SELECT * FROM audit_events WHERE stream = $1 ORDER BY seq DESC LIMIT 1", [stream]);
      const result = await fn(rows[0] ? toEvent(rows[0]) : null, async (e) => {
        await client.query(
          `INSERT INTO audit_events (stream, seq, ts, kind, actor, subject, payload, prev_hash, hash)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [e.stream, e.seq, e.ts, e.kind, e.actor, e.subject, JSON.stringify(e.payload), e.prevHash, e.hash],
        );
      });
      await client.query("COMMIT");
      return result;
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  }

  async events(stream: string, from = 1, to = Number.MAX_SAFE_INTEGER): Promise<AuditEvent[]> {
    const { rows } = await this.pool.query<EventRow>(
      "SELECT * FROM audit_events WHERE stream = $1 AND seq BETWEEN $2 AND $3 ORDER BY seq",
      [stream, from, to],
    );
    return rows.map(toEvent);
  }

  async head(stream: string): Promise<AuditEvent | null> {
    const { rows } = await this.pool.query<EventRow>("SELECT * FROM audit_events WHERE stream = $1 ORDER BY seq DESC LIMIT 1", [stream]);
    return rows[0] ? toEvent(rows[0]) : null;
  }

  async insertCheckpoint(cp: Checkpoint): Promise<void> {
    await this.pool.query(
      "INSERT INTO audit_checkpoints (stream, seq, hash, ts, key_id, signature) VALUES ($1,$2,$3,$4,$5,$6)",
      [cp.stream, cp.seq, cp.hash, cp.ts, cp.keyId, cp.signature],
    );
  }

  async checkpoints(stream: string): Promise<Checkpoint[]> {
    const { rows } = await this.pool.query<{ stream: string; seq: string; hash: string; ts: string; key_id: string; signature: string }>(
      "SELECT stream, seq, hash, ts, key_id, signature FROM audit_checkpoints WHERE stream = $1 ORDER BY id",
      [stream],
    );
    return rows.map((r) => ({ stream: r.stream, seq: Number(r.seq), hash: r.hash, ts: r.ts, keyId: r.key_id, signature: r.signature }));
  }

  /** Total events across all streams — the figure you bill on. */
  async totalEvents(): Promise<number> {
    return Number((await this.pool.query<{ n: string }>("SELECT count(*) AS n FROM audit_events")).rows[0].n);
  }
}
