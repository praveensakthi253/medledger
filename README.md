# MedLedger

A patient portal where access is enforced by the database and every read is recorded in a
tamper-evident audit ledger. Any edit, deletion, reordering or rewrite of the audit history is
detected and pinpointed to the exact entry.

> Prototype. Use synthetic data only (e.g. [Synthea](https://github.com/synthetichealth/synthea)). Never load real patient data.

## How it works

1. **Hash chain.** Every entry stores `hash = SHA-256(canonical JSON of {seq, ts, kind, actor, subject, payload, prevHash})`.
   Changing any old entry breaks its hash; deleting one breaks the next entry's `prevHash` link.
2. **Signed checkpoints.** On a schedule, the current head `{seq, hash, ts}` is signed with an Ed25519 key kept
   outside the database. Someone with database access who rewrites the whole chain with fresh hashes still can't
   forge the signature, so the checkpoint stops matching.
3. **Prevention in Postgres.** Triggers reject `UPDATE`, `DELETE` and `TRUNCATE` for every role, and the app role
   (`medledger_app`) only has `SELECT`/`INSERT`. Detection (1–2) covers anyone who gets around this, such as a
   superuser who disables triggers.
4. **Serialized appends.** A transaction-scoped advisory lock means concurrent app instances never fork the chain.

| Attack | Caught by |
|---|---|
| Edit a claim amount or visit note | `hash_mismatch` |
| Change who accessed a record | `hash_mismatch` |
| Delete or reorder rows | `seq_gap`, `prev_hash_mismatch` |
| Rewrite and re-hash the whole chain | `checkpoint_hash_mismatch` |
| Chop entries off the end | `checkpoint_beyond_head` |
| Forge a checkpoint | `checkpoint_unknown_key`, `checkpoint_bad_signature` |

## Patient portal (phase 2)

Access rules live in **Postgres row-level security**, so a bug in an API route still can't return rows the
user isn't allowed to see. Each request runs as the restricted role `medledger_portal` with only the user's id
set; the user's role and which patients they may see are looked up from tables, never trusted from the app.

| Role | Patients | Clinical visits | Claims |
|---|---|---|---|
| Doctor | assigned + break-glass | read and write | none |
| Nurse | assigned + break-glass | read only | none |
| Billing | all (name, MRN, birth date; no phone) | none | read, submit, change status |
| Patient | self | own, read only | own, read only |
| Admin (IT) | none | none | none (manages assignments, reads the audit trail) |

- **Break-glass access.** A doctor or nurse can open an unassigned patient for 1 hour by giving a reason of at
  least 20 characters. The grant and every read made through it are flagged in the ledger.
- **Every read is audited before data is returned.** If the ledger write fails, the request fails.
- **No clinical text in the ledger.** Visits are logged as a SHA-256 digest of their content.
- **Auth.** scrypt password hashes, constant-time comparison with the same response for unknown emails,
  256-bit session tokens stored only as hashes, `HttpOnly; SameSite=Strict` cookies.
- **HTTP baseline.** Strict CSP (`script-src 'self'`, no inline script), `frame-ancestors 'none'`, `nosniff`,
  JSON-only state-changing requests plus an Origin check (CSRF), allow-listed static files, no internal errors
  sent to clients, and UI rendering with `textContent` only (no `innerHTML`).
- **404, not 403**, for records you can't see, so IDs can't be probed.

## Data-loss prevention (phase 3)

The rules use the ledger as their event history. "How many patients has this nurse opened in the last
10 minutes?" is a query over `record.read` entries, so detection runs on the same tamper-evident data an auditor
checks. Every alert (`dlp.alert`) and block (`dlp.blocked`) is itself a ledger entry, and admins see them in the
portal.

| Rule | Default | Action |
|---|---|---|
| Read volume | distinct patients opened per 10 min: doctor/nurse alert >20, block >40; billing alert >50, block >100 | alert, then block (429) |
| Bulk export | doctor max 5 patients per export, patient 1 (own record); others can't export | block (403) |
| Export rate | doctor 10 per hour, patient 5 | block (429) |
| Break-glass export | records opened by emergency access can be viewed, never exported | block (403) |
| Break-glass volume | alert on the 3rd grant in 24h (high severity), block above 5 | alert, then block |
| Login lockout | 5 failed sign-ins per account in 15 min locks it for the window | block (429) |
| Off-hours access | reads 23:00–05:00 Asia/Kolkata | low-severity alert |
| Identifiers in notes | Aadhaar, PAN, card number etc. typed into a clinical note | low-severity alert |

**Outbound redaction.** Exports run free text through a scanner that finds Aadhaar (Verhoeff checksum), PAN,
ABHA numbers, payment cards (Luhn checksum), Indian mobile numbers and email addresses, and replaces them with
`[REDACTED:type]`. Checksums keep false positives low: an ordinary 12-digit number isn't flagged as Aadhaar.
Each export is logged per patient with its purpose and a SHA-256 digest of the exact bundle that left.

**Column-level protection.** The portal role can't select `patients.phone` at all; it's returned only through
`patient_phone()`, which requires clinical access. The patient list is capped at 50 rows with server-side search.

Thresholds live in `src/dlp/policy.ts`.

## Run it

Requires Node 23.6+ (runs TypeScript directly, no build step) and Postgres 14+.

```bash
npm install
npm test                                   # 28 ledger + scanner tests, no database needed
npm run test:db                            # 58 portal + DLP tests against a throwaway medledger_test database

createdb medledger_dev
export DATABASE_URL=postgres:///medledger_dev
npm run db:schema                          # ledger + portal schema
npm run keygen                             # checkpoint signing keys in keys/ (git-ignored)
npm run db:seed                            # synthetic patients, staff, visits, claims
npm run portal                             # http://localhost:3000
npm run verify                             # exit 0 = intact, 2 = tampering detected
```

Demo accounts (password `medledger-demo-2026`, all synthetic): `dr.anand@`, `dr.meera@`, `nurse.kavya@`,
`billing.ravi@`, `admin.sam@`, `asha@`, `vikram@` — each `@demo.medledger.test`. To try break-glass, sign in as
Dr. Anand and open `MRN-1003`.

`npm run demo:seed` appends 20 ledger-only demo claims if you just want to exercise `verify`.

Try tampering as a superuser, then verify again:

```bash
psql medledger_dev -c "ALTER TABLE ledger_entries DISABLE TRIGGER USER;
  UPDATE ledger_entries SET payload = jsonb_set(payload,'{amountPaise}','999999') WHERE seq=7;
  ALTER TABLE ledger_entries ENABLE TRIGGER USER;"
npm run verify   # TAMPERING DETECTED: seq 7 hash_mismatch
```

## Layout

```
src/canonical.ts       deterministic JSON so hashes are reproducible
src/crypto.ts          entry hashing, Ed25519 checkpoint signing
src/ledger.ts          Ledger.append / checkpoint, verifyChain
src/pg-store.ts        Postgres store (advisory-locked appends)
src/memory-store.ts    in-memory store for tests
src/cli/verify.ts      verification CLI
src/portal/            HTTP server, routes, auth, per-request database context
src/dlp/               data-loss rules (engine.ts), thresholds (policy.ts), identifier scanner (scanner.ts)
public/                portal UI (plain HTML/CSS/JS, no framework)
db/schema.sql          ledger tables, append-only triggers, least-privilege role
db/portal.sql          portal tables, row-level security policies, narrow SECURITY DEFINER functions
scripts/seed-portal.ts synthetic demo data
```

## Design notes and known limits

- **Keep PHI out of the ledger.** The ledger can't be edited, which conflicts with erasure rights (DPDP Act,
  GDPR). Store IDs and digests of records, not clinical notes. Erasing the source record then leaves a valid,
  content-free audit trail.
- **Checkpoints belong somewhere else too.** Today they sit in the same database. Copy them to storage the DB
  admin can't write (object storage with object lock, a separate account, or an RFC 3161 timestamp authority).
  Until then, an attacker with both DB access *and* the ability to delete checkpoints can roll back unanchored history.
- **Signing key** should come from a KMS or HSM in production, not a PEM file.
- Payload numbers must be within JS safe-integer range (store money as integer paise/cents).
- **Connect as a non-superuser in production.** Superusers bypass row-level security. The app already switches
  to `medledger_portal` per transaction, but the login itself should be a restricted role that is a member of it.
- **Lockout can be abused** to lock a known user out (denial of service). Production would add per-IP limits and
  CAPTCHA or step-up checks instead of a hard lock.
- **Rule checks aren't atomic.** Many parallel requests from one user can overshoot a limit by a few before the
  block applies. Fine for detection; a hard cap needs a per-user lock.
- **Redaction is pattern-based.** It catches structured identifiers, not names or addresses written in free text.
- Alerts are recorded and shown to admins but not yet sent anywhere (email, Slack, SIEM).

## Roadmap

- [x] **Phase 1: ledger core.** Hash chain, signed checkpoints, Postgres append-only schema, verify CLI, tests.
- [x] **Phase 2: patient portal + access control.** Roles enforced with Postgres row-level security; break-glass
      access with a required reason; every read logged to the ledger; 38 integration tests.
- [x] **Phase 3: data-loss prevention.** Read-volume, export, break-glass and off-hours rules on top of the ledger;
      identifier redaction on export; login lockout; column-level phone protection; 21 integration tests.
- [ ] **Phase 4: security audit.** Tag a deliberately vulnerable `v0-vulnerable` portal (broken access control,
      weak sessions, CSRF, stored XSS); attack it with OWASP ZAP and Burp; publish a findings report; fix with strict
      CSP (nonces), HSTS, SameSite cookies, CSRF tokens and input validation; re-scan and publish before/after.
- [ ] **Phase 5: productize.** Extract the ledger as an SDK + hosted verification API; external checkpoint
      anchoring; compliance export for auditors; landing page and 2–3 pilot users.
