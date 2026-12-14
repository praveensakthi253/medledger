# Threat model (STRIDE)

Scope: the MedLedger patient portal (`src/portal`), the tamper-evident ledger (`src/ledger.ts`,
`sdk/`), and the hosted Audit Kit API (`sdk/src/service.ts`). Synthetic data only; this model assumes
a future deployment handling real data and states what must be true then.

## Assets
- Patient clinical and demographic data (PHI).
- The audit trail itself (who accessed what) — both its confidentiality and its integrity.
- The checkpoint **signing key** (Ed25519 private key). Compromise breaks the integrity guarantee.
- Session tokens and API keys.

## Trust boundaries
1. Untrusted network → portal/API (HTTP).
2. Application role (`medledger_portal` / `auditkit_service`) → database. The app is **not** trusted
   with `UPDATE`/`DELETE` on the logs.
3. Database admin / superuser → database. Explicitly **outside** the integrity trust boundary: the
   design assumes an admin may try to rewrite history, and detection (hash chain + signed
   checkpoints) is what catches them.
4. Signing key holder → everything. The key is the root of trust and must live outside the DB (KMS).

## STRIDE

### Spoofing (identity)
- **Risk:** stolen/guessed credentials or sessions; forged API keys.
- **Controls:** scrypt password hashing with a server-side pepper, constant-time compare, identical
  response for unknown vs. wrong credentials; 256-bit session tokens stored only as hashes, with idle
  and absolute timeouts; API keys stored only as SHA-256 hashes; TOTP second factor for staff.
- **Residual:** phishing; device theft of an active session. Mitigate with short idle timeout and (future) device binding.

### Tampering (integrity)
- **Risk:** editing/deleting/back-dating records; rewriting the whole chain; truncating the tail.
- **Controls:** append-only triggers (prevention); SHA-256 hash chain + Ed25519 signed checkpoints
  (detection) that a DB admin cannot forge without the signing key; stream name folded into the hash;
  external checkpoint anchoring so even checkpoint deletion is detectable (`sdk/src/anchor.ts`).
- **Residual:** an attacker with the signing key **and** DB write access could forge consistently —
  hence the key must be in a KMS/HSM, rotated, and its public half published for independent verification.

### Repudiation
- **Risk:** a user denies an action.
- **Controls:** every read/write/export/break-glass is a ledger entry bound to the actor; the trail is
  tamper-evident and independently verifiable (`sdk/site/verify.html`).
- **Residual:** actions before authentication; shared service accounts (avoid them).

### Information disclosure (confidentiality)
- **Risk:** reading data beyond one's role; bulk exfiltration; leaking internals.
- **Controls:** Postgres row-level security; 404-not-403 for hidden records; column-level grants (billing
  can't read phone); export redaction of identifiers; read-volume/bulk-export limits; generic error
  responses; strict security headers; app-level field encryption for the most sensitive columns.
- **Residual:** a compromised app role can read rows its RLS allows; mitigate with least privilege and
  field encryption so the DB alone is not sufficient to read the most sensitive values.

### Denial of service
- **Risk:** request floods; targeted account lockout; expensive queries.
- **Controls:** per-IP and per-account rate limiting; bounded request bodies; capped result sets;
  parameterised, indexed queries.
- **Residual:** volumetric network DoS — needs infra (WAF/CDN), out of application scope.

### Elevation of privilege
- **Risk:** a low-privilege user acting as a higher one; SQL injection; bypassing app checks.
- **Controls:** role and permissions come from server-side tables, never client input; RLS enforces at
  the database so an app bug can't over-return; parameterised queries throughout; `SECURITY DEFINER`
  functions pin `search_path`. Verified by the exploit suite (`tests/exploits/`).
- **Residual:** a Postgres superuser bypasses RLS — connect as a non-superuser in production.

## Top risks, ranked
1. Signing-key compromise (→ KMS/HSM, rotation, published public key). 
2. Broken access control / IDOR (→ RLS + tests; already closed on the hardened build).
3. Credential/session theft (→ 2FA, short sessions, lockout).
4. Bulk PHI exfiltration (→ DLP limits, redaction, anomaly detection).

## Out of application scope (require infra/compliance)
Network DoS protection, host/container hardening, backups and disaster recovery, SIEM/monitoring,
third-party penetration test, HIPAA/DPDP compliance program, and BAAs/DPAs with customers.
