# Data retention and erasure

Healthcare privacy laws (India's DPDP Act, GDPR) give people a right to have personal data erased,
while medical-records and audit regulations require some data to be *kept* for years. An append-only,
tamper-evident ledger cannot delete entries — by design. This document explains how MedLedger
reconciles the two. It describes the intended model; some steps are implemented, others are noted as
required before any real-data deployment.

## Principle: separate the record from the proof

- **Operational data** (patient demographics, visit notes, claims) lives in ordinary, mutable tables
  (`patients`, `visits`, `claims`). It can be corrected and erased.
- **The audit ledger** records only *that* an event happened and a **digest** of its content, never the
  clinical text itself (see `src/portal/routes.ts`: visits are logged as `contentDigest`, not notes).

So erasing a patient's operational record leaves a valid, content-free audit trail: the ledger still
proves who accessed what and when, but the sensitive content it pointed to is gone, and the hash chain
stays intact because the ledger rows are never modified.

## Retention schedule (defaults; configure per jurisdiction)

| Data | Default retention | Basis |
|---|---|---|
| Clinical records (visits) | As required by local medical-records law (often 5–10+ years) | Legal obligation |
| Insurance claims | Per payer/tax requirements | Legal obligation |
| Audit ledger entries | At least as long as the records they describe | Audit obligation |
| Session rows | Deleted at expiry / logout | Data minimisation |
| DLP alerts | Operational window (e.g. 1–2 years) | Security operations |

## Erasure workflow (right to be forgotten)

1. **Verify and authorise** the request (identity, legal basis, and that no overriding retention
   obligation applies — e.g. an open claim or legal hold).
2. **Erase or crypto-shred the operational data.** Either delete the `patients`/`visits` rows, or, where
   a row must remain for referential reasons, blank the PHI columns. With field-level encryption
   (`sdk`/app crypto), destroying the record's data-encryption key renders the ciphertext unrecoverable
   ("crypto-shredding") without touching the ledger.
3. **Leave the ledger intact.** It holds only digests and identifiers, not content. Optionally append a
   new `data.erased` event recording that erasure happened and under what basis — erasure is itself an
   auditable action.
4. **Confirm** to the requester and record the completion.

## Why the ledger is exempt from erasure

- It contains no clinical content — only event metadata and one-way digests, which are not reversible
  to the original data.
- It is a legal audit record in its own right; integrity requires it be immutable.
- This split is the standard way to satisfy both "prove nothing was tampered with" and "erase my data".

## Required before real-data use
- A configurable retention policy engine and scheduled purge of expired operational data and sessions.
- Field-level encryption with per-record keys to enable crypto-shredding (`src` crypto helpers provide
  the primitive; key lifecycle management is still to be built).
- Legal review of the retention schedule per jurisdiction, and a documented legal-hold process.
