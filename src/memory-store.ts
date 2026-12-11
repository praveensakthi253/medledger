import type { Checkpoint, Entry, LedgerStore } from "./types.ts";

/** In-memory store for tests and demos. Deliberately exposes its arrays so tests can tamper. */
export class MemoryStore implements LedgerStore {
  entries: Entry[] = [];
  cps: Checkpoint[] = [];
  private lock: Promise<unknown> = Promise.resolve();

  withAppendLock<T>(fn: (head: Entry | null, insert: (entry: Entry) => Promise<void>) => Promise<T>): Promise<T> {
    const insert = async (entry: Entry) => {
      this.entries.push(structuredClone(entry));
    };
    const head = () => {
      const h = this.entries.at(-1);
      return h ? structuredClone(h) : null;
    };
    const run = this.lock.then(() => fn(head(), insert));
    this.lock = run.catch(() => undefined);
    return run;
  }

  async range(from: number, to = Number.MAX_SAFE_INTEGER): Promise<Entry[]> {
    return structuredClone(this.entries.filter((e) => e.seq >= from && e.seq <= to));
  }

  async head(): Promise<Entry | null> {
    const h = this.entries.at(-1);
    return h ? structuredClone(h) : null;
  }

  async insertCheckpoint(cp: Checkpoint): Promise<void> {
    this.cps.push(structuredClone(cp));
  }

  async checkpoints(): Promise<Checkpoint[]> {
    return structuredClone(this.cps);
  }
}
