import type pg from "pg";
import { canonicalize } from "../canonical.ts";
import { verifyChain, type Ledger } from "../ledger.ts";
import { randomUUID, type KeyObject } from "node:crypto";
import type { Dlp } from "../dlp/engine.ts";
import { redact } from "../dlp/scanner.ts";
import { dummyPasswordHash, newSessionToken, sha256Hex, verifyPassword } from "./auth.ts";
import { generateTotpSecret, otpauthUri, verifyTotp } from "./totp.ts";
import { asUser, pgErrorCode } from "./db.ts";
import { HttpError, Router, obj, str, uuidParam, type Ctx, type SessionUser } from "./http.ts";

export interface PortalDeps {
  pool: pg.Pool;
  ledger: Ledger;
  cookieSecure: boolean;
  sessionTtlSeconds: number;
  /** Idle timeout for sessions in seconds (default 1800). */
  sessionIdleSeconds?: number;
  /** Per-IP failed-login throttle (default 30 / 15 min). */
  loginIpLimit?: { maxFailures: number; windowMinutes: number };
  /** Public keys trusted for checkpoint verification in the audit view. */
  trustedKeys: KeyObject[];
  dlp: Dlp;
}

const PATIENT_LIST_LIMIT = 50;

const CLAIM_TRANSITIONS: Record<string, string[]> = {
  submitted: ["approved", "denied"],
  approved: ["paid"],
  denied: [],
  paid: [],
};

function requireUser(ctx: Ctx, ...roles: SessionUser["role"][]): SessionUser {
  if (!ctx.user) throw new HttpError(401, "sign in required");
  if (roles.length && !roles.includes(ctx.user.role)) throw new HttpError(403, "not permitted for your role");
  return ctx.user;
}

/** Maps database permission and validation errors to HTTP errors. */
async function guarded<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof HttpError) throw err;
    const code = pgErrorCode(err);
    const message = err instanceof Error ? err.message : "error";
    if (code === "42501") throw new HttpError(403, "not permitted");
    if (code === "22023") throw new HttpError(400, message);
    if (code === "P0002") throw new HttpError(404, message);
    if (code === "23503" || code === "22P02") throw new HttpError(400, "invalid reference");
    throw err;
  }
}

function sessionCookie(token: string, maxAge: number, secure: boolean): string {
  return [
    `sid=${token}`,
    "HttpOnly",
    "SameSite=Strict",
    "Path=/",
    `Max-Age=${maxAge}`,
    ...(secure ? ["Secure"] : []),
  ].join("; ");
}

export function buildRouter(deps: PortalDeps): Router {
  const { pool, ledger } = deps;
  const r = new Router();
  const actor = (u: SessionUser) => `user:${u.id}`;

  // In-memory per-IP failed-login throttle (complements the per-account lockout in
  // the ledger; catches credential-stuffing that spreads across many accounts).
  const ipLimit = deps.loginIpLimit ?? { maxFailures: 30, windowMinutes: 15 };
  const ipFailures = new Map<string, { count: number; resetAt: number }>();
  const ipThrottle = (ip: string) => {
    const b = ipFailures.get(ip);
    if (b && Date.now() < b.resetAt && b.count >= ipLimit.maxFailures) {
      throw new HttpError(429, "too many failed sign-ins from your network; try again later");
    }
  };
  const noteIpFailure = (ip: string) => {
    const now = Date.now();
    const b = ipFailures.get(ip);
    if (!b || now >= b.resetAt) ipFailures.set(ip, { count: 1, resetAt: now + ipLimit.windowMinutes * 60_000 });
    else b.count++;
  };
  // Pending TOTP enrolments: secret is held until the user confirms a code.
  const pendingTotp = new Map<string, { secret: string; exp: number }>();

  // ── Auth ──────────────────────────────────────────────────────────────────
  r.on("POST", "/api/login", async (ctx) => {
    ipThrottle(ctx.ip);
    const b = obj(ctx.body);
    const email = str(b, "email", { max: 254 }).toLowerCase();
    const password = typeof b.password === "string" && b.password.length <= 256 ? b.password : "";
    // Log a digest of the email, not the email itself.
    const loginSubject = `login:${sha256Hex(email).slice(0, 16)}`;
    await deps.dlp.checkLogin(loginSubject);

    const row = await asUser(pool, null, async (c) => {
      const { rows } = await c.query<{ user_id: string; password_hash: string; totp_secret: string | null }>(
        "SELECT * FROM auth_lookup($1)",
        [email],
      );
      return rows[0];
    });
    const ok = await verifyPassword(password, row?.password_hash ?? (await dummyPasswordHash()));
    if (!row || !ok) {
      noteIpFailure(ctx.ip);
      await ledger.append({ kind: "auth.login_failed", actor: "anonymous", subject: loginSubject, payload: {} });
      throw new HttpError(401, "invalid email or password");
    }

    // Second factor, when the account has enrolled one.
    if (row.totp_secret) {
      const code = typeof b.totpCode === "string" ? b.totpCode : "";
      if (!verifyTotp(row.totp_secret, code)) {
        noteIpFailure(ctx.ip);
        await ledger.append({ kind: "auth.login_failed", actor: `user:${row.user_id}`, subject: loginSubject, payload: { reason: "totp" } });
        throw new HttpError(401, code ? "invalid two-factor code" : "two-factor code required", );
      }
    }

    const token = newSessionToken();
    const user = await asUser(pool, null, async (c) => {
      await c.query("SELECT session_create($1, $2, $3)", [sha256Hex(token), row.user_id, deps.sessionTtlSeconds]);
      const { rows } = await c.query("SELECT * FROM session_resolve($1)", [sha256Hex(token)]);
      return rows[0];
    });
    await ledger.append({ kind: "auth.login", actor: `user:${row.user_id}`, subject: `user:${row.user_id}`, payload: {} });
    ctx.headers["Set-Cookie"] = sessionCookie(token, deps.sessionTtlSeconds, deps.cookieSecure);
    return { id: user.user_id, role: user.role, displayName: user.display_name, patientId: user.patient_id };
  });

  r.on("POST", "/api/logout", async (ctx) => {
    const token = ctx.cookies.sid;
    if (token) await asUser(pool, null, (c) => c.query("SELECT session_delete($1)", [sha256Hex(token)]));
    ctx.headers["Set-Cookie"] = sessionCookie("", 0, deps.cookieSecure);
    return { status: 204 };
  });

  r.on("GET", "/api/me", async (ctx) => requireUser(ctx));

  // ── Two-factor enrolment (TOTP) ─────────────────────────────────────────────
  // Begin: issue a secret + otpauth URI. Not active until confirmed with a code.
  r.on("POST", "/api/2fa/setup", async (ctx) => {
    const u = requireUser(ctx);
    const secret = generateTotpSecret();
    pendingTotp.set(u.id, { secret, exp: Date.now() + 10 * 60_000 });
    return { secret, otpauthUri: otpauthUri(secret, u.displayName) };
  });

  // Confirm: verify a code against the pending secret, then store it (2FA now required at login).
  r.on("POST", "/api/2fa/enable", async (ctx) => {
    const u = requireUser(ctx);
    const code = str(obj(ctx.body), "code", { max: 6 });
    const pending = pendingTotp.get(u.id);
    if (!pending || pending.exp < Date.now()) throw new HttpError(409, "start enrolment again (no pending secret)");
    if (!verifyTotp(pending.secret, code)) throw new HttpError(400, "code did not match; check your authenticator");
    await asUser(pool, u.id, (c) => c.query("SELECT set_totp_secret($1)", [pending.secret]));
    pendingTotp.delete(u.id);
    await ledger.append({ kind: "auth.login", actor: actor(u), subject: `user:${u.id}`, payload: { event: "2fa_enabled" } });
    return { enabled: true };
  });

  // Disable: requires a current valid code.
  r.on("POST", "/api/2fa/disable", async (ctx) => {
    const u = requireUser(ctx);
    const code = str(obj(ctx.body), "code", { max: 6 });
    const secret = await asUser(pool, u.id, async (c) =>
      (await c.query<{ s: string | null }>("SELECT get_totp_secret() AS s")).rows[0]?.s,
    );
    if (!secret) throw new HttpError(409, "two-factor is not enabled");
    if (!verifyTotp(secret, code)) throw new HttpError(400, "invalid code");
    await asUser(pool, u.id, (c) => c.query("SELECT set_totp_secret(NULL)"));
    return { enabled: false };
  });

  // ── Patients ──────────────────────────────────────────────────────────────
  r.on("GET", "/api/patients", async (ctx) => {
    const u = requireUser(ctx);
    const q = (ctx.query.get("q") ?? "").trim().slice(0, 100);
    return asUser(pool, u.id, async (c) => {
      // Capped, so no single request can pull the whole patient list (billing sees every patient).
      const { rows } = await c.query(
        `SELECT id, mrn, full_name AS "fullName", to_char(date_of_birth, 'YYYY-MM-DD') AS "dateOfBirth",
                access_basis(id) AS access
         FROM patients
         WHERE $1 = '' OR mrn = upper($1) OR full_name ILIKE '%' || replace(replace(replace($1, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%'
         ORDER BY full_name LIMIT ${PATIENT_LIST_LIMIT}`,
        [q],
      );
      await ledger.append({
        kind: "record.read",
        actor: actor(u),
        subject: "patients:list",
        payload: { resource: "patient_list", query: q ? sha256Hex(q).slice(0, 16) : null, patientIds: rows.map((p) => p.id) },
      });
      return rows;
    });
  });

  r.on("GET", "/api/patients/:id", async (ctx) => {
    const u = requireUser(ctx);
    const id = uuidParam(ctx.params.id);
    return asUser(pool, u.id, async (c) => {
      const { rows } = await c.query(
        `SELECT id, mrn, full_name AS "fullName", to_char(date_of_birth, 'YYYY-MM-DD') AS "dateOfBirth",
                patient_phone(id) AS phone, access_basis(id) AS access
         FROM patients WHERE id = $1`,
        [id],
      );
      // 404, not 403: don't confirm that a patient you can't see exists.
      if (!rows[0]) throw new HttpError(404, "patient not found");
      await deps.dlp.checkRead(u, id);
      await ledger.append({
        kind: "record.read",
        actor: actor(u),
        subject: `patient:${id}`,
        payload: { resource: "demographics", access: rows[0].access ?? u.role },
      });
      return rows[0];
    });
  });

  r.on("GET", "/api/patients/:id/visits", async (ctx) => {
    const u = requireUser(ctx);
    const id = uuidParam(ctx.params.id);
    return asUser(pool, u.id, async (c) => {
      const access = (await c.query<{ a: string | null }>("SELECT access_basis($1) AS a", [id])).rows[0].a;
      if (!access) throw new HttpError(404, "patient not found");
      await deps.dlp.checkRead(u, id);
      const { rows } = await c.query(
        `SELECT v.id, to_char(v.visit_date, 'YYYY-MM-DD') AS "visitDate", v.reason, v.notes,
                v.diagnosis_codes AS "diagnosisCodes", staff_name(v.author_id) AS author
         FROM visits v
         WHERE v.patient_id = $1 ORDER BY v.visit_date DESC, v.created_at DESC`,
        [id],
      );
      // The read is logged before any data leaves. If logging fails, the request fails.
      await ledger.append({
        kind: "record.read",
        actor: actor(u),
        subject: `patient:${id}`,
        payload: { resource: "visits", count: rows.length, access, breakGlass: access === "break_glass" },
      });
      return { access, visits: rows };
    });
  });

  r.on("POST", "/api/patients/:id/visits", async (ctx) => {
    const u = requireUser(ctx, "doctor");
    const id = uuidParam(ctx.params.id);
    const b = obj(ctx.body);
    const reason = str(b, "reason", { max: 200 });
    const notes = str(b, "notes", { max: 5000, optional: true });
    const codes = Array.isArray(b.diagnosisCodes) ? b.diagnosisCodes : [];
    if (codes.length > 20 || !codes.every((x) => typeof x === "string" && /^[A-Z][0-9A-Z.]{1,7}$/.test(x))) {
      throw new HttpError(400, "diagnosisCodes must be ICD-10 codes like I10 or E11.9");
    }
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const access = (await c.query<{ a: string | null }>("SELECT access_basis($1) AS a", [id])).rows[0].a;
        if (!access) throw new HttpError(404, "patient not found");
        const { rows } = await c.query(
          `INSERT INTO visits (patient_id, author_id, reason, notes, diagnosis_codes)
           VALUES ($1, $2, $3, $4, $5) RETURNING id, to_char(visit_date, 'YYYY-MM-DD') AS "visitDate"`,
          [id, u.id, reason, notes, codes],
        );
        // Ledger stores a digest of the note, never the note: the ledger can't be erased.
        await ledger.append({
          kind: "visit.created",
          actor: actor(u),
          subject: `patient:${id}`,
          payload: { visitId: rows[0].id, contentDigest: sha256Hex(canonicalize({ reason, notes, codes })), access },
        });
        // Aadhaar, card numbers etc. don't belong in clinical notes: allow, but flag for review.
        await deps.dlp.flagIdentifiersInNote(u, id, redact(`${reason}\n${notes}`).findings.map((f) => f.type));
        return { status: 201, body: rows[0] };
      }),
    );
  });

  // ── Claims ────────────────────────────────────────────────────────────────
  r.on("GET", "/api/claims", async (ctx) => {
    const u = requireUser(ctx, "billing", "patient");
    return asUser(pool, u.id, async (c) => {
      const { rows } = await c.query(
        `SELECT cl.id, cl.patient_id AS "patientId", p.full_name AS "patientName", cl.visit_id AS "visitId",
                cl.amount_paise::text AS "amountPaise", cl.payer, cl.status, cl.updated_at AS "updatedAt"
         FROM claims cl JOIN patients p ON p.id = cl.patient_id
         ORDER BY cl.created_at DESC`,
      );
      await ledger.append({
        kind: "record.read",
        actor: actor(u),
        subject: "claims:list",
        payload: { resource: "claims", claimIds: rows.map((x) => x.id) },
      });
      return rows.map((x) => ({ ...x, amountPaise: Number(x.amountPaise) }));
    });
  });

  r.on("POST", "/api/claims", async (ctx) => {
    const u = requireUser(ctx, "billing");
    const b = obj(ctx.body);
    const patientId = uuidParam(typeof b.patientId === "string" ? b.patientId : undefined, "patientId");
    const visitId = b.visitId == null ? null : uuidParam(typeof b.visitId === "string" ? b.visitId : undefined, "visitId");
    const amount = b.amountPaise;
    if (typeof amount !== "number" || !Number.isSafeInteger(amount) || amount <= 0 || amount > 10_000_000_00) {
      throw new HttpError(400, "amountPaise must be a positive whole number up to 10,000,000 rupees");
    }
    const payer = str(b, "payer", { max: 100 });
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const { rows } = await c.query(
          `INSERT INTO claims (patient_id, visit_id, amount_paise, payer, created_by)
           VALUES ($1, $2, $3, $4, $5) RETURNING id, status`,
          [patientId, visitId, amount, payer, u.id],
        );
        await ledger.append({
          kind: "claim.submitted",
          actor: actor(u),
          subject: `claim:${rows[0].id}`,
          payload: { patientId, visitId, amountPaise: amount, payer },
        });
        return { status: 201, body: rows[0] };
      }),
    );
  });

  r.on("PATCH", "/api/claims/:id", async (ctx) => {
    const u = requireUser(ctx, "billing");
    const id = uuidParam(ctx.params.id);
    const to = str(obj(ctx.body), "status", { max: 20 });
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const { rows } = await c.query<{ status: string }>("SELECT status FROM claims WHERE id = $1 FOR UPDATE", [id]);
        if (!rows[0]) throw new HttpError(404, "claim not found");
        const from = rows[0].status;
        if (!CLAIM_TRANSITIONS[from]?.includes(to)) throw new HttpError(409, `cannot move a claim from ${from} to ${to}`);
        await c.query("UPDATE claims SET status = $2, updated_at = now() WHERE id = $1", [id, to]);
        await ledger.append({ kind: "claim.adjusted", actor: actor(u), subject: `claim:${id}`, payload: { from, to } });
        return { id, status: to };
      }),
    );
  });

  // ── Break-glass ───────────────────────────────────────────────────────────
  r.on("POST", "/api/break-glass", async (ctx) => {
    const u = requireUser(ctx, "doctor", "nurse");
    const b = obj(ctx.body);
    const mrn = str(b, "mrn", { max: 40 });
    const reason = str(b, "reason", { min: 20, max: 500 });
    await deps.dlp.checkBreakGlass(u);
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const { rows } = await c.query<{ patient_id: string; expires_at: Date }>("SELECT * FROM break_glass_open($1, $2)", [mrn, reason]);
        const { patient_id, expires_at } = rows[0];
        await ledger.append({
          kind: "access.break_glass",
          actor: actor(u),
          subject: `patient:${patient_id}`,
          payload: { reason, expiresAt: expires_at.toISOString() },
        });
        return { status: 201, body: { patientId: patient_id, expiresAt: expires_at.toISOString() } };
      }),
    );
  });

  // ── Export ────────────────────────────────────────────────────────────────
  r.on("POST", "/api/exports", async (ctx) => {
    const u = requireUser(ctx);
    const b = obj(ctx.body);
    if (!Array.isArray(b.patientIds) || b.patientIds.length === 0 || b.patientIds.length > 1000) {
      throw new HttpError(400, "patientIds must be a non-empty array");
    }
    const ids = [...new Set(b.patientIds.map((x) => uuidParam(typeof x === "string" ? x : undefined, "patientIds")))];
    const purpose = str(b, "purpose", { min: 5, max: 200 });
    await deps.dlp.checkExport(u, ids.length);

    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const exportId = randomUUID();
        let redactions = 0;
        const patients = [];
        for (const id of ids) {
          const p = (await c.query(
            `SELECT id, mrn, full_name AS "fullName", to_char(date_of_birth, 'YYYY-MM-DD') AS "dateOfBirth",
                    patient_phone(id) AS phone, access_basis(id) AS access
             FROM patients WHERE id = $1`,
            [id],
          )).rows[0];
          if (!p?.access) throw new HttpError(404, "patient not found");
          // Emergency access is for treating the patient now, not for taking records away.
          if (p.access === "break_glass") await deps.dlp.rejectBreakGlassExport(u, id);
          const visits = (await c.query(
            `SELECT id, to_char(visit_date, 'YYYY-MM-DD') AS "visitDate", reason, notes, diagnosis_codes AS "diagnosisCodes"
             FROM visits WHERE patient_id = $1 ORDER BY visit_date`,
            [id],
          )).rows.map((v) => {
            const rr = redact(v.reason);
            const rn = redact(v.notes);
            redactions += rr.findings.length + rn.findings.length;
            return { ...v, reason: rr.text, notes: rn.text };
          });
          const { access: _access, ...demographics } = p;
          patients.push({ ...demographics, visits });
        }
        const bundle = {
          exportId,
          generatedAt: new Date().toISOString(),
          exportedBy: u.displayName,
          purpose,
          redactions,
          patients,
        };
        const bundleDigest = sha256Hex(canonicalize(bundle));
        for (const p of patients) {
          await ledger.append({
            kind: "record.exported",
            actor: actor(u),
            subject: `patient:${p.id}`,
            payload: { exportId, purpose, patientCount: patients.length, redactions, bundleDigest },
          });
        }
        ctx.headers["Content-Disposition"] = `attachment; filename="medledger-export-${exportId}.json"`;
        return bundle;
      }),
    );
  });

  // ── Admin ─────────────────────────────────────────────────────────────────
  r.on("GET", "/api/admin/users", async (ctx) => {
    const u = requireUser(ctx, "admin");
    return asUser(pool, u.id, async (c) => {
      const { rows } = await c.query(
        `SELECT u.id, u.email, u.display_name AS "displayName", u.role, u.disabled,
                coalesce(array_agg(a.patient_id) FILTER (WHERE a.patient_id IS NOT NULL), '{}') AS "assignedPatientIds"
         FROM users u LEFT JOIN care_assignments a ON a.user_id = u.id
         GROUP BY u.id ORDER BY u.role, u.display_name`,
      );
      return rows;
    });
  });

  r.on("POST", "/api/admin/assignments", async (ctx) => {
    const u = requireUser(ctx, "admin");
    const b = obj(ctx.body);
    const userId = uuidParam(typeof b.userId === "string" ? b.userId : undefined, "userId");
    const patientId = uuidParam(typeof b.patientId === "string" ? b.patientId : undefined, "patientId");
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const target = (await c.query<{ role: string }>("SELECT role FROM users WHERE id = $1", [userId])).rows[0];
        if (!target) throw new HttpError(404, "user not found");
        if (!["doctor", "nurse"].includes(target.role)) throw new HttpError(400, "only doctors and nurses can be assigned patients");
        await c.query("INSERT INTO care_assignments (user_id, patient_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", [userId, patientId]);
        await ledger.append({ kind: "access.assignment_added", actor: actor(u), subject: `patient:${patientId}`, payload: { userId } });
        return { status: 201, body: { userId, patientId } };
      }),
    );
  });

  r.on("DELETE", "/api/admin/assignments/:userId/:patientId", async (ctx) => {
    const u = requireUser(ctx, "admin");
    const userId = uuidParam(ctx.params.userId, "userId");
    const patientId = uuidParam(ctx.params.patientId, "patientId");
    return guarded(() =>
      asUser(pool, u.id, async (c) => {
        const { rowCount } = await c.query("DELETE FROM care_assignments WHERE user_id = $1 AND patient_id = $2", [userId, patientId]);
        if (!rowCount) throw new HttpError(404, "assignment not found");
        await ledger.append({ kind: "access.assignment_removed", actor: actor(u), subject: `patient:${patientId}`, payload: { userId } });
        return { status: 204 };
      }),
    );
  });

  const staffNames = (u: SessionUser) =>
    asUser(pool, u.id, async (c) => {
      const { rows } = await c.query<{ id: string; display_name: string }>("SELECT id, display_name FROM users");
      return new Map(rows.map((x) => [`user:${x.id}`, x.display_name]));
    });

  r.on("GET", "/api/admin/alerts", async (ctx) => {
    const u = requireUser(ctx, "admin");
    const names = await staffNames(u);
    const events = await deps.dlp.recentEvents(100);
    return events.map((e) => ({ ...e, actorName: names.get(e.actor) ?? e.actor }));
  });

  r.on("GET", "/api/admin/audit", async (ctx) => {
    const u = requireUser(ctx, "admin");
    const names = await staffNames(u);
    const limit = Math.min(Math.max(Number(ctx.query.get("limit")) || 100, 1), 500);
    const subject = ctx.query.get("subject");
    const store = ledger.store;
    const all = await store.range(1);
    const report = verifyChain(all, await store.checkpoints(), deps.trustedKeys);
    const filtered = subject ? all.filter((e) => e.subject === subject) : all;
    return {
      integrity: { ok: report.ok, entriesChecked: report.entriesChecked, anchoredThrough: report.anchoredThrough, issues: report.issues },
      entries: filtered.slice(-limit).reverse().map((e) => ({ ...e, actorName: names.get(e.actor) ?? e.actor })),
    };
  });

  return r;
}
