# MedLedger — case study

**One line:** a healthcare records platform whose audit trail can't be secretly altered — even by a database
administrator — with least-privilege access enforced by the database, data-loss controls, a documented security
audit, and the audit engine extracted as a sellable multi-tenant API.

> Portfolio project. Synthetic data only (Synthea-style). Not a certified medical product.

## The problem

Most "audit logs" in health-tech are an ordinary database table anyone with write access can quietly edit, so a
team can't actually prove to an auditor that records weren't tampered with. Enforcing who may see which patient
is usually left to application code, which is easy to get wrong (IDOR). MedLedger addresses both.

## What I built

- **Tamper-evident ledger** — a SHA-256 hash chain with Ed25519-signed checkpoints. Any edit, deletion,
  reordering, full rewrite, or truncation is detected and pinpointed to the exact entry. A verifier reports
  integrity, and an **independent, trustless verifier** (browser + CLI) lets an auditor confirm it offline from
  an exported bundle, without trusting the server.
- **Patient portal with database-enforced access** — five roles (doctor, nurse, billing, patient, admin) under
  Postgres **row-level security**, so an application bug can't return rows a user isn't allowed to see. Emergency
  "break-glass" access requires a written reason, expires in an hour, and is flagged in the ledger.
- **Data-loss prevention** — per-user read-volume and export limits, bulk-export blocking, redaction of Aadhaar/
  PAN/card/phone identifiers from exports, and an **unsupervised anomaly detector** that learns each user's normal
  access pattern and flags deviations.
- **Security audit** — a deliberately vulnerable build plus an exploit suite mapped to the OWASP Top 10; tests
  assert each flaw is exploitable on the vulnerable build and fixed on the hardened one.
- **Hardening** — TOTP 2FA, session lifecycle, per-IP throttling, field-level encryption, external checkpoint
  anchoring, a KMS-ready signer, and supply-chain security (CodeQL, Dependabot, SBOM, secret scanning) in CI.
- **Productised** — the ledger pulled out as a multi-tenant **Audit Kit**: a TypeScript SDK and a hosted API
  (API-key auth, per-tenant signed chains, usage metering), with a landing page.

## Results

- **7 of 7** OWASP-mapped vulnerabilities (IDOR, stored XSS, CSRF, weak sessions, missing headers, verbose
  errors, no lockout) exploitable on the vulnerable build and **closed** on the hardened one — proven on every
  CI run, not just claimed. IDOR and stored XSS were also confirmed by hand in a browser.
- **150 automated tests** (unit + integration against Postgres) green in CI.
- Tamper detection verified against a **Postgres superuser** who disabled the protections and edited a row — the
  verifier still caught it.

## Stack

TypeScript (Node, no build step), PostgreSQL (row-level security, triggers, SECURITY DEFINER functions),
Ed25519 / AES-256-GCM / scrypt / TOTP via the standard library, GitHub Actions CI, CodeQL.

## Honest scope

This is engineering hardening on synthetic data. Handling real patient data commercially additionally requires a
HIPAA/DPDP compliance program, BAAs/DPAs, a third-party penetration test, SOC 2 / ISO 27001, and hardened
production infrastructure — see `docs/COMPLIANCE.md`.

---

## Resume bullets (ready to paste)

- Built a **tamper-evident healthcare audit ledger** (SHA-256 hash chain + Ed25519 signed checkpoints) that
  detects any unauthorized edit, deletion, or rewrite of clinical and billing records — catching tampering even
  by a database superuser who disabled the controls.
- Enforced **least-privilege access for 5 roles using PostgreSQL row-level security** (not just app code), with
  logged, time-boxed emergency "break-glass" access; verified with an OWASP-mapped exploit suite.
- Ran a **security audit**: found and fixed 7 vulnerabilities (IDOR, stored XSS, CSRF, weak sessions, missing
  CSP/HSTS, verbose errors, no lockout) across a deliberately vulnerable build, with automated before/after proof.
- Added **data-loss prevention** (export limits, identifier redaction) and an **unsupervised access-anomaly
  detector** that flags abnormal record access.
- Hardened auth and crypto: **TOTP 2FA, field-level AES-256-GCM encryption, external checkpoint anchoring,
  KMS-ready signing**, and supply-chain security (CodeQL, Dependabot, SBOM, secret scanning) in CI with **150
  passing tests**.
- Extracted the ledger into a **multi-tenant "audit-log-as-a-service" SDK + API** with per-tenant signed chains,
  API-key auth, and usage-based metering.
