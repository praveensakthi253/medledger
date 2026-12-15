# Architecture

MedLedger is three things that share one idea — an **append-only, tamper-evident audit ledger**:

1. a **patient portal** where the database enforces who can see what,
2. the **DLP layer** that limits and watches how data leaves, and
3. the **Audit Kit**, the ledger pulled out as a standalone, multi-tenant product.

```mermaid
flowchart TB
  subgraph Client
    UI[Portal UI<br/>textContent only, strict CSP]
    AUD[Independent verifier<br/>browser / CLI]
  end

  subgraph Portal["Patient portal (src/portal)"]
    HTTP[HTTP layer<br/>JSON-only, Origin check, headers]
    AUTH[Auth<br/>scrypt+pepper, TOTP 2FA, sessions]
    ROUTES[Routes<br/>per-request restricted role]
    DLP[DLP engine<br/>limits, redaction, anomaly model]
  end

  subgraph DB["PostgreSQL"]
    RLS[(Operational tables<br/>row-level security)]
    LED[(ledger_entries<br/>append-only triggers)]
    CP[(checkpoints)]
  end

  subgraph Crypto
    SIGN[Signer<br/>Ed25519 / KMS]
    ANCHOR[(External anchor<br/>write-once)]
  end

  UI -->|cookie session| HTTP --> AUTH --> ROUTES
  ROUTES -->|"SET ROLE medledger_portal<br/>set app.user_id"| RLS
  ROUTES --> DLP
  ROUTES -->|append every read/write/export| LED
  DLP -->|alerts, blocks, anomalies| LED
  LED --> SIGN -->|signed checkpoint| CP
  SIGN --> ANCHOR
  AUD -->|verify chain + signatures| LED
  AUD -.->|trusts only an out-of-band public key| SIGN
```

## Request path (a doctor opens a patient)

1. **HTTP layer** (`src/portal/server.ts`) sets security headers, checks the request is JSON and same-origin, resolves the session (idle + absolute timeout), and attaches the client IP.
2. **Auth** gates it; if the account enrolled TOTP, a valid code was required at login.
3. **Routes** (`src/portal/routes.ts`) run the query as the restricted `medledger_portal` role with only `app.user_id` set. **Row-level security** (`db/portal.sql`) decides which rows return — a route bug can't over-return. Records you can't see return 404, not 403.
4. **DLP** (`src/dlp/`) runs before data is returned: volume limits, break-glass checks, and the **anomaly model** scoring the access against the user's learned baseline.
5. The read is **appended to the ledger** before the response is sent. If that append fails, the request fails.

## The ledger (`src/ledger.ts`, `sdk/`)

- Each entry stores `hash = SHA-256(canonical JSON of {…, prevHash})`, chaining to the one before it.
- A scheduled **checkpoint** signs the chain head (Ed25519 via a `CheckpointSigner`, swappable for KMS) and mirrors it to an **external anchor**, so deleting checkpoints from the DB is detectable.
- **Prevention** (append-only triggers, least-privilege role) and **detection** (hash chain + signed checkpoints) are two independent layers: detection catches anyone who gets past prevention, including a DB admin.

## Trustless verification

Operators export an **evidence bundle** (events + checkpoints + public key). Anyone verifies it offline — in the browser (`sdk/site/verify.html`, Web Crypto) or via the CLI — recomputing the chain and checking signatures against a key they obtained independently. The server is never trusted.

## Audit Kit (`sdk/`)

The same ledger, generalised to **many tenants**: each tenant is an independent chain (`stream`, folded into every hash). Exposed as a TypeScript SDK and a hosted HTTP API (API-key auth, per-key rate limits, usage metering for billing).

## Map

| Concern | Where |
|---|---|
| Hashing / signing / canonical JSON | `src/canonical.ts`, `src/crypto.ts`, `sdk/src/hash.ts` |
| Ledger + verification | `src/ledger.ts`, `sdk/src/verify.ts` |
| Access control | `db/portal.sql` (RLS), `src/portal/routes.ts` |
| Auth & 2FA | `src/portal/auth.ts`, `src/portal/totp.ts` |
| DLP + anomaly detection | `src/dlp/` |
| Field encryption | `src/field-crypto.ts` |
| External anchoring / signer | `sdk/src/anchor.ts`, `sdk/src/signer.ts` |
| Hosted API | `sdk/src/service.ts` |
| Security story | `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/audit-report.md` |
