# MedLedger Audit Kit

A tamper-evident audit-trail service, extracted from the MedLedger portal (phases 1–4) into a
standalone, multi-tenant kit. Record every access and change as an append-only, hash-linked event;
sign the chain on a schedule; prove at any time that nothing was altered.

This is the productised core — the piece meant to be sold as an SDK plus a hosted verification API,
billed by event volume. The landing page is in [site/index.html](site/index.html).

> Prototype / portfolio project. Synthetic data only; not a certified compliance product.

## Why

Most "audit logs" are an ordinary table anyone with write access can edit. The Audit Kit makes edits,
deletions, reordering and back-dating **detectable**, and proves integrity to an auditor — the evidence
teams need for HIPAA, SOC 2, India's DPDP Act and ABDM. (AWS QLDB was retired in 2025, leaving a gap.)

## Design

- **Streams.** Each tenant (or record type) is an independent hash chain, named by `stream`. The
  stream name is part of every event's hash, so an event can't be moved between chains.
- **Hash chain.** `hash = SHA-256(canonical JSON of {stream, seq, ts, kind, actor, subject, payload, prevHash})`.
- **Signed checkpoints.** The head of each stream is signed with an Ed25519 key kept outside the
  database, so even a full rewrite by a DB admin fails verification. Key rotation is supported via
  `trustedKeys`.
- **Two layers.** Postgres triggers make the event and checkpoint tables append-only and the service
  runs as the least-privilege `auditkit_service` role (prevention); the hash chain and checkpoints
  catch anyone who gets around that (detection).
- **Shared core.** Deterministic JSON and SHA-256/Ed25519 helpers are shared with the reference
  ledger in `../src` (`canonical.ts`, `crypto.ts`).

## SDK

```ts
import pg from "pg";
import { AuditKit } from "medledger-audit-kit"; // in this repo: ../sdk/src/index.ts

const kit = new AuditKit(new pg.Pool({ connectionString: process.env.DATABASE_URL }), {
  signingKey,        // Ed25519 private key (KeyObject) — from KMS/HSM/env, not the DB
  signingPublicKey,
});

await kit.append("tenant-42", { kind: "record.read", actor: "user:7", subject: "patient:9" });
await kit.checkpoint("tenant-42");                  // sign the head (run on a schedule)
const report = await kit.verify("tenant-42");       // { ok: true, anchoredThrough, issues: [] }
```

## Hosted API

```bash
DATABASE_URL=postgres:///medledger npm run api:schema   # create the audit_* tables + role
ADMIN_KEY=choose-a-secret DATABASE_URL=postgres:///medledger npm run api   # :4000
```

| Method & path | Auth | Purpose |
|---|---|---|
| `POST /v1/tenants` | admin key | Create a tenant; returns its API key **once** |
| `POST /v1/events` | API key | Append an event |
| `POST /v1/checkpoints` | API key | Sign the stream head |
| `GET /v1/verify` | API key | Integrity report |
| `GET /v1/events` | API key | List events |
| `GET /v1/usage` | API key | Event count (billing) |
| `GET /v1/export` | API key | Download an evidence bundle for independent verification |
| `GET /healthz` | — | Liveness |

```bash
KEY=$(curl -s -X POST localhost:4000/v1/tenants -H "Authorization: Bearer $ADMIN_KEY" \
  -H 'content-type: application/json' -d '{"name":"Acme Health"}' | jq -r .apiKey)

curl -X POST localhost:4000/v1/events -H "Authorization: Bearer $KEY" \
  -H 'content-type: application/json' \
  -d '{"kind":"record.read","actor":"user:42","subject":"patient:1042"}'

curl localhost:4000/v1/verify -H "Authorization: Bearer $KEY"
```

Auth is a bearer API key (`mlk_…`); only its SHA-256 is stored. Each key is rate-limited per minute.
Tenants are isolated — a key only ever sees its own stream.

## Independent (trustless) verification

An auditor can confirm a stream was never altered **without trusting or contacting the server**. Export an
evidence bundle (events + signed checkpoints + the public key), hand it over with the public key obtained
through a separate channel, and verify it offline:

- **Browser:** open [site/verify.html](site/verify.html), load the bundle, paste the key, Verify. It
  re-computes the hash chain and checks the Ed25519 checkpoints with Web Crypto — no backend, no network.
- **CLI:** `node sdk/src/cli/audit-verify.ts bundle.json --pub operator.pub.pem` (exit 0 intact, 2 tampered,
  3 key not independently confirmed).

```bash
# operator exports a bundle
DATABASE_URL=postgres:///medledger node sdk/src/cli/export.ts tenant-42 > bundle.json
# auditor verifies it with the independently-obtained key
node sdk/src/cli/audit-verify.ts bundle.json --pub operator.pub.pem
```

The public key is included in the bundle for convenience, but a pass only proves the chain is signed by
**that** key — so the auditor must confirm its fingerprint out of band. Both tools make this explicit.

## Tests

```bash
npm run test:sdk   # Audit Kit + HTTP service, against a throwaway _test database
```

## Limits / next steps

- Checkpoints are stored in the same database; for the strongest guarantee, mirror them to
  write-once storage, a separate account, or an RFC 3161 / transparency-log anchor.
- Rate limiting and billing counters are in-memory per process; a multi-node deployment needs a
  shared store (Redis) and metered usage records.
- Signing key should come from a KMS/HSM in production, not a PEM file.
- No payload-size quota or schema registry yet.
