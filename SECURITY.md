# Security model

MedLedger is a security project, so its own design is organised around a **defence-in-layers**
model: validate input, grant least privilege, require approval for risky actions, check what goes
out, and log everything for audit. This document maps that model onto the concrete controls in the
code, with file references, and is honest about what each layer does and does not cover.

It is written against a general agent/application security checklist (input checks → least-privilege →
action approval → output checks → logs + audit). MedLedger is a web application and an API, not an
autonomous agent, so some agent-specific risks (runaway tool loops, hallucinated actions) do not
apply; those are marked N/A rather than stretched to fit.

## Key risks and how they're handled

| Risk | Applies? | Control in MedLedger |
|---|---|---|
| **Broken access control / IDOR** | Yes | Postgres row-level security decides every row; API returns 404 (not 403) for records you can't see. `db/portal.sql`, tested in `tests/portal.test.ts`, exploited-then-fixed in `docs/audit-report.md`. |
| **Data leakage** | Yes | Column-level grants (billing can't read `patients.phone`), export redaction of IDs, read-volume and bulk-export limits, break-glass records never exportable. `src/dlp/`, `db/portal.sql`. |
| **Excessive agency / privilege** | Yes | The app connects as a restricted role (`medledger_portal` / `auditkit_service`), never the owner; superusers are explicitly out of the trust boundary. `db/schema.sql`, `db/portal.sql`, `sdk/schema.sql`. |
| **Tampering with records (insider)** | Yes | Append-only triggers (prevention) plus a hash chain and Ed25519 signed checkpoints (detection) that catch even an admin who disables the triggers. `src/ledger.ts`, `sdk/src/`. |
| **Injection (XSS / SQL)** | Yes | Parameterised queries throughout; UI renders with `textContent`; strict CSP with no inline script. `src/portal/server.ts`, `public/app.js`. |
| **CSRF** | Yes | JSON-only state changes + Origin check; `SameSite=Strict` cookies. `src/portal/server.ts`. |
| **Auth failures / brute force** | Yes | scrypt hashes, constant-time compare, hashed session tokens, login lockout. `src/portal/auth.ts`, `src/dlp/engine.ts`. |
| **Prompt injection** | N/A | No LLM or untrusted-instruction surface in this system. |
| **Hallucinated actions / runaway loops** | N/A | No autonomous agent; all actions are explicit API calls. |

## Defence in layers

### 1. Input checks (validate, filter)
- Every request body is validated for type, length and format before use; a bad UUID is a `400`
  before any query runs (`src/portal/http.ts`, `src/portal/routes.ts`).
- Identifiers that don't belong in clinical notes are scanned for and flagged (`src/dlp/scanner.ts`).
- Request bodies are size-capped; state-changing requests must be `application/json`.

### 2. Least-privilege access
- The application never connects as the database owner. It runs as `medledger_portal` /
  `auditkit_service`, which can `SELECT`/`INSERT` but cannot `UPDATE` or `DELETE` the logs.
- Within a request, Postgres row-level security restricts rows to what the signed-in user may see;
  roles and assignments come from tables, not from anything the client sends.
- Sensitive columns (phone) are exposed only through a function that re-checks access.
- **Read-only by default:** writes are allowed only on the specific endpoints and roles that need them.

### 3. Action approval (human-in-the-loop for risky steps)
- **Break-glass**: reading a record you're not assigned to requires a typed justification, lasts one
  hour, and is flagged in the ledger (`db/portal.sql`, `src/portal/routes.ts`).
- Claim state changes follow an allowed-transition map; invalid transitions are rejected.
- Irreversible/bulk actions are capped (bulk export blocked, export rate-limited) rather than trusted.

### 4. Output checks (no secrets or PII leaking out)
- Exports run free text through an identifier scanner and redact Aadhaar/PAN/ABHA/card/phone/email
  (`src/dlp/scanner.ts`).
- Internal errors (SQL text, stack traces) are never sent to clients — a generic message is returned
  and details are logged server-side (`src/portal/server.ts`, `sdk/src/service.ts`).
- Security headers (CSP, HSTS, nosniff, framing) on every response.

### 5. Logs + audit (every action recorded, tamper-evident)
- Every read, write, export, break-glass grant, DLP alert and block is appended to the ledger.
- The ledger is **tamper-evident**: hash-chained and anchored by signed checkpoints, so the audit
  trail itself can't be quietly rewritten. An admin-only view and a `verify` CLI report integrity.
- Auditors can verify **independently**, from an exported evidence bundle and the public key, without
  trusting the server (`sdk/site/verify.html`, `sdk/src/cli/audit-verify.ts`).

## Secrets

- The checkpoint signing key lives in `keys/` (git-ignored) for the demo; production should use a
  KMS/HSM. It is never stored in the database. API keys are stored only as SHA-256 hashes.
- No real secrets are committed; demo accounts use a synthetic password documented in the seed script.

## Testing (red-team before launch)

- A deliberately vulnerable build (`src/vuln/`) and an exploit suite mapped to the OWASP Top 10
  (`tests/exploits/`) attack both builds; `npm run test:db` asserts every flaw is exploitable on the
  vulnerable build and fixed on the hardened one. Findings and fixes: `docs/audit-report.md`.

## Known limits / residual risk

- Checkpoints are stored in the same database; strongest assurance needs an external anchor.
- Login lockout is per-account (targeted-DoS risk); add per-IP throttling.
- DLP counters are not perfectly atomic under high concurrency; redaction is pattern-based.
- No TLS in the demo; `COOKIE_SECURE=1` and HSTS switch on behind a TLS terminator.

## Vulnerability disclosure

This is a portfolio project built with synthetic data only, but security reports are welcome.

- **Report privately**: open a GitHub security advisory ("Report a vulnerability") on the repository, or
  open a minimal issue asking for a private channel — do not post exploit details in a public issue.
- **Please include**: affected component/file, reproduction steps, and impact.
- **Scope**: this repository's code. Out of scope: anything requiring a Postgres superuser (that is an
  assumed-trusted role, see docs/THREAT_MODEL.md), findings only reachable with the deliberately
  vulnerable `src/vuln/` build, and denial-of-service by brute volume.
- **Expectations**: no bounty (portfolio project); good-faith research is appreciated and credited.
- **Safe harbour**: testing only against your own local, synthetic deployment — never against real data
  or third-party systems.

See also `docs/THREAT_MODEL.md` (STRIDE) and `docs/audit-report.md` (the internal OWASP audit).
