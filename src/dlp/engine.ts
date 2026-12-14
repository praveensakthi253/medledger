import type pg from "pg";
import type { Ledger } from "../ledger.ts";
import { HttpError, type SessionUser } from "../portal/http.ts";
import { DEFAULT_POLICY, isOffHours, type DlpPolicy } from "./policy.ts";
import type { BehaviorModel } from "./anomaly.ts";

/**
 * Data-loss prevention rules. The ledger is the event history: "how many
 * patients has this user opened in the last 10 minutes?" is a query over
 * record.read entries, so detection runs on the same tamper-evident data an
 * auditor would check. Every alert and block is itself a ledger entry.
 *
 * Known limit: check-then-act isn't atomic, so concurrent requests from one
 * user can overshoot a limit by a few. Good enough for detection; a hard cap
 * would need a per-user advisory lock.
 */
export class Dlp {
  readonly policy: DlpPolicy;
  private readonly pool: pg.Pool;
  private readonly ledger: Ledger;
  private readonly now: () => Date;
  /** Optional learned anomaly model; when set, reads are also scored for anomalies. */
  readonly model: BehaviorModel | null;

  constructor(
    pool: pg.Pool,
    ledger: Ledger,
    policy: DlpPolicy = DEFAULT_POLICY,
    now: () => Date = () => new Date(),
    model: BehaviorModel | null = null,
  ) {
    this.pool = pool;
    this.ledger = ledger;
    this.policy = policy;
    this.now = now;
    this.model = model;
  }

  private since(minutes: number): string {
    return new Date(this.now().getTime() - minutes * 60_000).toISOString();
  }

  private async count(sql: string, params: unknown[]): Promise<number> {
    return Number((await this.pool.query<{ n: string }>(sql, params)).rows[0].n);
  }

  /** Writes a dlp.alert unless one for the same rule and actor exists since `sinceIso`. */
  private async alertOnce(actor: string, rule: string, sinceIso: string, payload: Record<string, unknown>): Promise<void> {
    const already = await this.count(
      `SELECT count(*) AS n FROM ledger_entries
       WHERE actor = $1 AND kind = 'dlp.alert' AND payload->>'rule' = $2 AND ts >= $3`,
      [actor, rule, sinceIso],
    );
    if (!already) await this.ledger.append({ kind: "dlp.alert", actor, subject: actor, payload: { rule, ...payload } });
  }

  private async block(actor: string, rule: string, payload: Record<string, unknown>, status: number, message: string): Promise<never> {
    await this.ledger.append({ kind: "dlp.blocked", actor, subject: actor, payload: { rule, ...payload } });
    throw new HttpError(status, message);
  }

  /** Call before returning any single-patient record. */
  async checkRead(user: SessionUser, patientId: string): Promise<void> {
    const actor = `user:${user.id}`;
    const t = this.policy.readVolume.byRole[user.role];
    if (t) {
      const window = this.policy.readVolume.windowMinutes;
      const since = this.since(window);
      const { rows } = await this.pool.query<{ n: string; seen: boolean | null }>(
        `SELECT count(DISTINCT subject) AS n, bool_or(subject = $3) AS seen
         FROM ledger_entries
         WHERE actor = $1 AND kind = 'record.read' AND subject LIKE 'patient:%' AND ts >= $2`,
        [actor, since, `patient:${patientId}`],
      );
      // Re-opening a record you already opened in this window doesn't count again.
      const distinct = Number(rows[0].n) + (rows[0].seen ? 0 : 1);
      if (distinct > t.blockAbove) {
        await this.block(actor, "read_volume", { distinctPatients: distinct, limit: t.blockAbove, windowMinutes: window }, 429,
          "Unusual access volume. This request was blocked and the security team has been notified.");
      }
      if (distinct > t.alertAbove) {
        await this.alertOnce(actor, "read_volume", since, { severity: "medium", distinctPatients: distinct, threshold: t.alertAbove, windowMinutes: window });
      }
    }
    if (user.role !== "patient" && isOffHours(this.now(), this.policy.offHours)) {
      await this.alertOnce(actor, "off_hours", this.since(8 * 60), { severity: "low", timeZone: this.policy.offHours.timeZone });
    }
    if (this.model?.has(actor)) await this.scoreAnomaly(actor, patientId);
  }

  /** Learned anomaly scoring: compares this access against the user's baseline. */
  private async scoreAnomaly(actor: string, patientId: string): Promise<void> {
    const model = this.model!;
    const window = model.cfg.windowMinutes;
    const since = this.since(window);
    const subject = `patient:${patientId}`;
    // The current read isn't logged yet, so add it to the window counts.
    const { rows } = await this.pool.query<{ reads: string; distinct: string; seen_window: boolean | null }>(
      `SELECT count(*) AS reads, count(DISTINCT subject) AS distinct, bool_or(subject = $3) AS seen_window
       FROM ledger_entries
       WHERE actor = $1 AND kind = 'record.read' AND subject LIKE 'patient:%' AND ts >= $2`,
      [actor, since, subject],
    );
    const everSeen = await this.count(
      "SELECT count(*) AS n FROM ledger_entries WHERE actor = $1 AND kind = 'record.read' AND subject = $2",
      [actor, subject],
    );
    const hour = Number(
      new Intl.DateTimeFormat("en-GB", { timeZone: model.cfg.timeZone, hour: "2-digit", hourCycle: "h23" }).format(this.now()),
    );
    const result = model.score(actor, {
      hour,
      recentReads: Number(rows[0].reads) + 1,
      recentDistinctPatients: Number(rows[0].distinct) + (rows[0].seen_window ? 0 : 1),
      isNewPatient: everSeen === 0,
    });
    if (!result?.flagged) return;

    // Dedupe: at most one anomaly per actor per window.
    const already = await this.count(
      "SELECT count(*) AS n FROM ledger_entries WHERE actor = $1 AND kind = 'dlp.anomaly' AND ts >= $2",
      [actor, since],
    );
    if (already) return;
    await this.ledger.append({
      kind: "dlp.anomaly",
      actor,
      subject,
      payload: { rule: "behavioral_anomaly", severity: result.score >= 0.85 ? "high" : "medium", score: result.score, reasons: result.reasons },
    });
  }

  /** Call before opening a break-glass grant. */
  async checkBreakGlass(user: SessionUser): Promise<void> {
    const actor = `user:${user.id}`;
    const since = this.since(24 * 60);
    const t = this.policy.breakGlassPerDay;
    const next = 1 + (await this.count(
      "SELECT count(*) AS n FROM ledger_entries WHERE actor = $1 AND kind = 'access.break_glass' AND ts >= $2",
      [actor, since],
    ));
    if (next > t.blockAbove) {
      await this.block(actor, "break_glass_volume", { grantsToday: next - 1, limit: t.blockAbove }, 429,
        "Too many emergency access requests today. Contact the privacy officer.");
    }
    if (next > t.alertAbove) {
      await this.alertOnce(actor, "break_glass_volume", since, { severity: "high", grantsToday: next, threshold: t.alertAbove });
    }
  }

  /** Call before building an export. Break-glass checks are done by the caller, which knows the access basis. */
  async checkExport(user: SessionUser, patientCount: number): Promise<void> {
    const actor = `user:${user.id}`;
    const max = this.policy.export.maxPatientsPerExport[user.role];
    const perHour = this.policy.export.maxExportsPerHour[user.role];
    if (max === undefined || perHour === undefined) throw new HttpError(403, "your role can't export records");
    if (patientCount > max) {
      await this.block(actor, "bulk_export", { requestedPatients: patientCount, limit: max }, 403,
        `Bulk export is not allowed: at most ${max} patient${max === 1 ? "" : "s"} per export.`);
    }
    const recent = await this.count(
      `SELECT count(DISTINCT payload->>'exportId') AS n FROM ledger_entries
       WHERE actor = $1 AND kind = 'record.exported' AND ts >= $2`,
      [actor, this.since(60)],
    );
    if (recent >= perHour) {
      await this.block(actor, "export_rate", { exportsLastHour: recent, limit: perHour }, 429,
        "Export limit reached for this hour.");
    }
  }

  /** Call before checking a password. `loginSubject` is the ledger subject for this email. */
  async checkLogin(loginSubject: string): Promise<void> {
    const { maxFailures, windowMinutes } = this.policy.loginLockout;
    const failures = await this.count(
      "SELECT count(*) AS n FROM ledger_entries WHERE subject = $1 AND kind = 'auth.login_failed' AND ts >= $2",
      [loginSubject, this.since(windowMinutes)],
    );
    if (failures >= maxFailures) {
      await this.block("anonymous", "login_lockout", { subject: loginSubject, failures, windowMinutes }, 429,
        `Too many failed sign-ins. Try again in ${windowMinutes} minutes.`);
    }
  }

  async rejectBreakGlassExport(user: SessionUser, patientId: string): Promise<never> {
    return this.block(`user:${user.id}`, "break_glass_export", { patientId }, 403,
      "Records opened with emergency access can be viewed but not exported.");
  }

  /** Latest alerts and blocks, newest first. */
  async recentEvents(limit: number) {
    const { rows } = await this.pool.query(
      `SELECT seq::int, ts, kind, actor, subject, payload FROM ledger_entries
       WHERE kind IN ('dlp.alert', 'dlp.blocked', 'dlp.anomaly') ORDER BY seq DESC LIMIT $1`,
      [limit],
    );
    return rows as { seq: number; ts: string; kind: string; actor: string; subject: string; payload: Record<string, unknown> }[];
  }

  /** Flags (but allows) clinical notes that contain identifiers that don't belong there. */
  async flagIdentifiersInNote(user: SessionUser, patientId: string, types: string[]): Promise<void> {
    if (!types.length) return;
    await this.ledger.append({
      kind: "dlp.alert",
      actor: `user:${user.id}`,
      subject: `patient:${patientId}`,
      payload: { rule: "identifier_in_note", severity: "low", types: [...new Set(types)].sort() },
    });
  }
}
