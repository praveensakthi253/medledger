/**
 * Unsupervised access-anomaly detection for the DLP layer.
 *
 * Not deep learning: it learns a per-user behavioural BASELINE from historical
 * access events (how many records they usually open in a window, which hours
 * they work, how often they touch a patient they've never seen) and scores each
 * new access by how far it deviates. Unsupervised fits healthcare: there are no
 * labelled "breach" examples to train on, and the model stays explainable — every
 * flag comes with the features that caused it, which an auditor can read.
 *
 * A production system could swap this scorer for a heavier model (isolation
 * forest, autoencoder); the baseline/feature interface would stay the same.
 */

export interface AccessEvent {
  /** ISO timestamp. */
  ts: string;
  /** The subject accessed, e.g. "patient:1042". */
  subject: string;
}

/** Features of a single access, relative to recent activity. */
export interface AccessFeatures {
  hour: number; // 0–23, local to the configured zone
  recentReads: number; // reads by this user in the trailing window
  recentDistinctPatients: number; // distinct subjects in the trailing window
  isNewPatient: boolean; // subject never seen before by this user
}

export interface AnomalyConfig {
  windowMinutes: number; // trailing window for the volume features
  /** Flag when the combined score exceeds this (0–1). */
  threshold: number;
  timeZone: string;
}

export const DEFAULT_ANOMALY_CONFIG: AnomalyConfig = {
  windowMinutes: 10,
  threshold: 0.7,
  timeZone: "Asia/Kolkata",
};

// ── Running statistics (Welford) ──
interface Running {
  n: number;
  mean: number;
  m2: number;
}
const newRunning = (): Running => ({ n: 0, mean: 0, m2: 0 });
function observe(r: Running, x: number): void {
  r.n++;
  const d = x - r.mean;
  r.mean += d / r.n;
  r.m2 += d * (x - r.mean);
}
const stddev = (r: Running): number => (r.n > 1 ? Math.sqrt(r.m2 / (r.n - 1)) : 0);

/** A learned baseline for one user. */
export interface UserBaseline {
  windowMinutes: number;
  reads: Running; // reads per window
  distinct: Running; // distinct patients per window
  hourCounts: number[]; // length 24, reads per hour
  totalAccesses: number;
  newPatientRate: number; // fraction of accesses that were to a new patient
}

function hourIn(ts: string, tz: string): number {
  return Number(new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", hourCycle: "h23" }).format(new Date(ts)));
}

/**
 * Learns a baseline for one user from their historical access events. Bins events
 * into fixed windows to characterise normal volume, and tracks active hours and
 * how often the user legitimately opens a never-seen patient.
 */
export function trainUser(events: AccessEvent[], cfg: AnomalyConfig = DEFAULT_ANOMALY_CONFIG): UserBaseline {
  const sorted = [...events].sort((a, b) => a.ts.localeCompare(b.ts));
  const reads = newRunning();
  const distinct = newRunning();
  const hourCounts = new Array(24).fill(0);
  const seen = new Set<string>();
  let newPatientCount = 0;

  // Volume stats: count reads/distinct per non-overlapping window bucket.
  const bucketMs = cfg.windowMinutes * 60_000;
  let bucketStart = sorted.length ? Date.parse(sorted[0].ts) : 0;
  let bucketReads = 0;
  let bucketPatients = new Set<string>();
  const flushBucket = () => {
    if (bucketReads > 0) {
      observe(reads, bucketReads);
      observe(distinct, bucketPatients.size);
    }
    bucketReads = 0;
    bucketPatients = new Set<string>();
  };

  for (const e of sorted) {
    const t = Date.parse(e.ts);
    while (t >= bucketStart + bucketMs) {
      flushBucket();
      bucketStart += bucketMs;
    }
    bucketReads++;
    bucketPatients.add(e.subject);
    hourCounts[hourIn(e.ts, cfg.timeZone)]++;
    if (!seen.has(e.subject)) {
      newPatientCount++;
      seen.add(e.subject);
    }
  }
  flushBucket();

  return {
    windowMinutes: cfg.windowMinutes,
    reads,
    distinct,
    hourCounts,
    totalAccesses: sorted.length,
    newPatientRate: sorted.length ? newPatientCount / sorted.length : 1,
  };
}

export interface AnomalyScore {
  score: number; // 0–1
  flagged: boolean;
  reasons: string[]; // human-readable contributors
}

const logistic = (x: number): number => 1 / (1 + Math.exp(-x));

/**
 * Scores an access against a baseline. Each feature yields a 0–1 sub-score; the
 * max dominates (one strongly anomalous dimension is enough), blended with the
 * mean so several mild deviations also add up.
 */
export function scoreAccess(baseline: UserBaseline, f: AccessFeatures, cfg: AnomalyConfig = DEFAULT_ANOMALY_CONFIG): AnomalyScore {
  const reasons: string[] = [];
  const subs: number[] = [];

  // Not enough history to judge — don't cry wolf.
  if (baseline.totalAccesses < 20) return { score: 0, flagged: false, reasons: ["insufficient baseline"] };

  const volZ = (f.recentReads - baseline.reads.mean) / Math.max(stddev(baseline.reads), 1);
  if (volZ > 0) {
    const s = logistic(volZ - 3); // ~0.5 at 3σ above normal
    subs.push(s);
    if (s > 0.5) reasons.push(`access volume ${f.recentReads} in ${cfg.windowMinutes}m vs usual ~${baseline.reads.mean.toFixed(1)}`);
  }

  const distZ = (f.recentDistinctPatients - baseline.distinct.mean) / Math.max(stddev(baseline.distinct), 1);
  if (distZ > 0) {
    const s = logistic(distZ - 3);
    subs.push(s);
    if (s > 0.5) reasons.push(`${f.recentDistinctPatients} distinct patients vs usual ~${baseline.distinct.mean.toFixed(1)}`);
  }

  // Hour rarity: how unusual is this hour for the user?
  const maxHour = Math.max(...baseline.hourCounts, 1);
  const hourShare = baseline.hourCounts[f.hour] / maxHour;
  const hourScore = 1 - hourShare; // 1 = never active this hour
  if (hourScore > 0.85) {
    subs.push(hourScore);
    reasons.push(`access at an hour this user is rarely active (${String(f.hour).padStart(2, "0")}:00)`);
  }

  // A new patient is only suspicious for users who seldom open new patients.
  if (f.isNewPatient && baseline.newPatientRate < 0.2) {
    const s = 0.6 * (1 - baseline.newPatientRate);
    subs.push(s);
    reasons.push("opened a patient never accessed before (unusual for this user)");
  }

  if (!subs.length) return { score: 0, flagged: false, reasons: [] };
  const max = Math.max(...subs);
  const mean = subs.reduce((a, b) => a + b, 0) / subs.length;
  const score = Math.min(1, 0.7 * max + 0.3 * mean);
  return { score: Number(score.toFixed(3)), flagged: score >= cfg.threshold, reasons };
}

/** A set of learned baselines, keyed by actor. */
export class BehaviorModel {
  private readonly baselines = new Map<string, UserBaseline>();
  readonly cfg: AnomalyConfig;

  constructor(cfg: AnomalyConfig = DEFAULT_ANOMALY_CONFIG) {
    this.cfg = cfg;
  }

  train(actor: string, events: AccessEvent[]): void {
    this.baselines.set(actor, trainUser(events, this.cfg));
  }

  has(actor: string): boolean {
    return this.baselines.has(actor);
  }

  score(actor: string, f: AccessFeatures): AnomalyScore | null {
    const b = this.baselines.get(actor);
    return b ? scoreAccess(b, f, this.cfg) : null;
  }

  /** Users that have a learned baseline. */
  actors(): string[] {
    return [...this.baselines.keys()];
  }

  /**
   * (Re)learns every user's baseline from historical patient reads in the ledger,
   * replacing the current baselines. Run periodically (e.g. hourly/nightly) on the
   * live model held by the DLP engine. Only `record.read` on patient subjects is
   * used — the same tamper-evident data the rules already run on.
   */
  async loadFromLedger(pool: MinimalPool): Promise<void> {
    const { rows } = await pool.query<{ actor: string; ts: string; subject: string }>(
      `SELECT actor, ts, subject FROM ledger_entries
       WHERE kind = 'record.read' AND subject LIKE 'patient:%' ORDER BY actor, ts`,
    );
    const byActor = new Map<string, AccessEvent[]>();
    for (const r of rows) {
      const list = byActor.get(r.actor) ?? [];
      list.push({ ts: r.ts, subject: r.subject });
      byActor.set(r.actor, list);
    }
    this.baselines.clear();
    for (const [actor, events] of byActor) if (events.length >= 20) this.train(actor, events);
  }
}

interface MinimalPool {
  query<T>(sql: string, params?: unknown[]): Promise<{ rows: T[] }>;
}

/** Convenience: a fresh model trained from the ledger. */
export async function trainFromLedger(pool: MinimalPool, cfg: AnomalyConfig = DEFAULT_ANOMALY_CONFIG): Promise<BehaviorModel> {
  const model = new BehaviorModel(cfg);
  await model.loadFromLedger(pool);
  return model;
}
