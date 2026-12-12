export type Role = "doctor" | "nurse" | "billing" | "patient" | "admin";

export interface Threshold {
  /** Above this: write a dlp.alert (once per window). */
  alertAbove: number;
  /** Above this: block the request and write dlp.blocked. */
  blockAbove: number;
}

export interface DlpPolicy {
  /** Distinct patient records one user may open within the window. */
  readVolume: { windowMinutes: number; byRole: Partial<Record<Role, Threshold>> };
  /** Break-glass grants per user per 24 hours. */
  breakGlassPerDay: Threshold;
  /** Exports: roles not listed can't export at all. Break-glass patients are never exportable. */
  export: {
    maxPatientsPerExport: Partial<Record<Role, number>>;
    maxExportsPerHour: Partial<Record<Role, number>>;
  };
  /** Failed sign-ins per account before it is locked for the window. */
  loginLockout: { maxFailures: number; windowMinutes: number };
  /** Reads during these local hours raise a low-severity alert. */
  offHours: { timeZone: string; startHour: number; endHour: number };
}

export const DEFAULT_POLICY: DlpPolicy = {
  readVolume: {
    windowMinutes: 10,
    byRole: {
      doctor: { alertAbove: 20, blockAbove: 40 },
      nurse: { alertAbove: 20, blockAbove: 40 },
      billing: { alertAbove: 50, blockAbove: 100 },
    },
  },
  breakGlassPerDay: { alertAbove: 2, blockAbove: 5 },
  export: {
    maxPatientsPerExport: { doctor: 5, patient: 1 },
    maxExportsPerHour: { doctor: 10, patient: 5 },
  },
  loginLockout: { maxFailures: 5, windowMinutes: 15 },
  offHours: { timeZone: "Asia/Kolkata", startHour: 23, endHour: 5 },
};

/** True if `at` falls in [startHour, endHour) local time; the range may wrap midnight. */
export function isOffHours(at: Date, cfg: DlpPolicy["offHours"]): boolean {
  const hour = Number(
    new Intl.DateTimeFormat("en-GB", { timeZone: cfg.timeZone, hour: "2-digit", hourCycle: "h23" }).format(at),
  );
  return cfg.startHour <= cfg.endHour
    ? hour >= cfg.startHour && hour < cfg.endHour
    : hour >= cfg.startHour || hour < cfg.endHour;
}
