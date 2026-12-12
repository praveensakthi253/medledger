/**
 * ⚠️  DELIBERATELY VULNERABLE — TRAINING TARGET ONLY  ⚠️
 *
 * This is the `v0-vulnerable` build of the MedLedger portal. It is the SAME app
 * as src/portal/, with its defences removed on purpose, so the exploit suite in
 * tests/exploits/ can demonstrate each flaw and the hardened version can show
 * the fix. It is the MedLedger equivalent of OWASP WebGoat / DVWA.
 *
 * It runs only against synthetic data and refuses to bind to anything but
 * loopback (see main-v0.ts). Never deploy it, expose it, or point it at real data.
 *
 * Planted flaws (each tagged VULN-n and mapped to its fix in docs/audit-report.md):
 *   VULN-1  Broken access control / IDOR: queries run as the table owner, so
 *           Postgres row-level security is bypassed and the only "check" is a
 *           guessable URL id. Any signed-in user reads any patient.
 *   VULN-2  Stored XSS: visit notes are returned to a page that renders them as
 *           HTML (see public-v0/app.js using innerHTML).
 *   VULN-3  No CSRF defence: no Origin check and form-encoded bodies are accepted,
 *           so a cross-site form can submit state-changing requests.
 *   VULN-4  Weak sessions: tokens are a predictable counter, stored in plaintext,
 *           in a non-HttpOnly cookie, and never expire.
 *   VULN-5  Missing security headers: no CSP, HSTS, nosniff or framing protection.
 *   VULN-6  Verbose errors: internal SQL/stack messages are sent to the client.
 *   VULN-7  No rate limiting / lockout: unlimited password guesses.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import type pg from "pg";
import { newSessionToken as _unused, verifyPassword } from "../portal/auth.ts";
import { parseCookies } from "../portal/http.ts";

void _unused;
const PUBLIC_DIR = fileURLToPath(new URL("../../public-v0/", import.meta.url));

// VULN-4: session tokens are a simple incrementing counter, kept in memory in
// the clear, with no expiry. Predictable and forgeable.
let sessionCounter = 1000;
const sessions = new Map<string, { userId: string; role: string; displayName: string; patientId: string | null }>();

async function body(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const raw = Buffer.concat(chunks).toString("utf8");
  if (!raw) return {};
  // VULN-3: accept form-encoded bodies too, so a cross-site <form> auto-submit works.
  const type = (req.headers["content-type"] ?? "").split(";")[0].trim();
  if (type === "application/x-www-form-urlencoded") return Object.fromEntries(new URLSearchParams(raw));
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

function json(res: ServerResponse, status: number, data: unknown, headers: Record<string, string> = {}): void {
  res.writeHead(status, { ...headers, "Content-Type": "application/json" }); // VULN-5: no security headers at all
  res.end(JSON.stringify(data));
}

/**
 * The vulnerable portal. `pool` connects as the schema OWNER, not the restricted
 * medledger_portal role — so RLS never applies (VULN-1).
 */
export function createVulnServer(pool: pg.Pool): Server {
  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const method = req.method ?? "GET";
    const cookies = parseCookies(req.headers.cookie);
    const user = cookies.sid ? sessions.get(cookies.sid) : undefined;

    try {
      // Static files
      if (method === "GET" && (url.pathname === "/" || url.pathname === "/app.js" || url.pathname === "/styles.css")) {
        const file = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
        const type = file.endsWith(".js") ? "text/javascript" : file.endsWith(".css") ? "text/css" : "text/html";
        res.writeHead(200, { "Content-Type": type });
        res.end(await readFile(PUBLIC_DIR + file));
        return;
      }

      if (method === "POST" && url.pathname === "/api/login") {
        const b = await body(req);
        const email = String(b.email ?? "").toLowerCase();
        // VULN-7: no lockout, unlimited attempts.
        const row = (await pool.query("SELECT id, role, display_name, patient_id, password_hash FROM users WHERE email = $1", [email])).rows[0];
        if (!row || !(await verifyPassword(String(b.password ?? ""), row.password_hash))) {
          json(res, 401, { error: "invalid email or password" });
          return;
        }
        const token = `sess-${sessionCounter++}`; // VULN-4: predictable
        sessions.set(token, { userId: row.id, role: row.role, displayName: row.display_name, patientId: row.patient_id });
        // VULN-4: not HttpOnly, no SameSite, no Secure, no Max-Age.
        json(res, 200, { id: row.id, role: row.role, displayName: row.display_name, patientId: row.patient_id }, { "Set-Cookie": `sid=${token}; Path=/` });
        return;
      }

      if (url.pathname === "/api/me") {
        if (!user) return json(res, 401, { error: "sign in required" });
        return json(res, 200, { id: user.userId, role: user.role, displayName: user.displayName, patientId: user.patientId });
      }

      if (method === "GET" && url.pathname === "/api/patients") {
        if (!user) return json(res, 401, { error: "sign in required" });
        // Looks scoped, but see the per-record endpoint below.
        const rows = (await pool.query(
          `SELECT id, mrn, full_name AS "fullName", to_char(date_of_birth,'YYYY-MM-DD') AS "dateOfBirth" FROM patients ORDER BY full_name`,
        )).rows;
        return json(res, 200, rows);
      }

      // VULN-1: IDOR. Any signed-in user can read ANY patient's visits by id.
      // There is no access_basis() check and the query runs as the owner, so RLS
      // doesn't save us either. Changing the id in the URL is the whole exploit.
      const visitsMatch = url.pathname.match(/^\/api\/patients\/([^/]+)\/visits$/);
      if (method === "GET" && visitsMatch) {
        if (!user) return json(res, 401, { error: "sign in required" });
        const patientId = visitsMatch[1];
        const rows = (await pool.query(
          `SELECT id, to_char(visit_date,'YYYY-MM-DD') AS "visitDate", reason, notes, diagnosis_codes AS "diagnosisCodes"
           FROM visits WHERE patient_id = $1 ORDER BY visit_date DESC`,
          [patientId],
        )).rows;
        return json(res, 200, { visits: rows });
      }

      // VULN-1 + VULN-2: any signed-in user can write a visit to any patient, and
      // the note is stored verbatim with no sanitisation (stored XSS lands when a
      // viewer's page renders it as HTML).
      if (method === "POST" && visitsMatch) {
        if (!user) return json(res, 401, { error: "sign in required" });
        const b = await body(req);
        const patientId = visitsMatch[1];
        const author = (await pool.query("SELECT id FROM users WHERE role = 'doctor' LIMIT 1")).rows[0].id;
        const r = await pool.query(
          `INSERT INTO visits (patient_id, author_id, reason, notes, diagnosis_codes) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
          [patientId, author, String(b.reason ?? ""), String(b.notes ?? ""), []],
        );
        return json(res, 201, { id: r.rows[0].id });
      }

      json(res, 404, { error: "not found" });
    } catch (err) {
      // VULN-6: leak the internal error (SQL text, stack) straight to the client.
      json(res, 500, { error: String(err instanceof Error ? err.stack : err) });
    }
  });
}
