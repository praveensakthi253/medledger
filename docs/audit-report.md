# MedLedger security audit — findings and remediation

**Target:** MedLedger patient portal
**Scope:** The `v0` training build (`src/vuln/`) versus the hardened build (`src/portal/`), both on loopback against a synthetic database.
**Method:** Authenticated and unauthenticated exploit probes (`tests/exploits/probes.ts`), each mapped to OWASP Top 10 (2021), run against both builds. Stored-XSS and IDOR were additionally confirmed by hand in a browser.
**Data:** Synthetic only (Synthea-style demo accounts). No real patient data was used.

All testing was performed by the project owner against their own application, which is the intended use of the included vulnerable build. The vulnerable build refuses to start without `ALLOW_VULNERABLE=1` and binds only to `127.0.0.1`.

## Summary

| # | Finding | OWASP | Severity | v0 | Hardened |
|---|---|---|---|---|---|
| 1 | IDOR: any patient reads any other patient's record by changing the URL id | A01 Broken Access Control | Critical | Vulnerable | Fixed |
| 2 | Stored XSS in visit notes | A03 Injection | High | Vulnerable | Fixed |
| 3 | No CSRF defence on state-changing requests | A01 Broken Access Control | High | Vulnerable | Fixed |
| 4 | Weak session tokens (predictable, plaintext, not HttpOnly, no expiry) | A07 Auth Failures | High | Vulnerable | Fixed |
| 5 | Missing security headers (CSP, HSTS, nosniff, framing) | A05 Misconfiguration | Medium | Vulnerable | Fixed |
| 6 | Verbose errors leak stack traces / SQL to clients | A05 Misconfiguration | Medium | Vulnerable | Fixed |
| 7 | No lockout or rate limit on failed sign-ins | A07 Auth Failures | Medium | Vulnerable | Fixed |

Six are exercised automatically by the exploit suite; stored XSS (#2) is proven by its missing mitigation (CSP, #5) plus a manual browser check. All seven are closed on the hardened build, and the exploit suite asserts this on every run.

---

## Findings

### 1. IDOR / broken access control (Critical)

**OWASP:** A01:2021 Broken Access Control.

**v0.** The visits query runs as the database owner, so row-level security never applies, and the route checks nothing beyond "are you signed in". Any authenticated user reads any patient by id.

```
# signed in as patient Asha, requesting patient Vikram:
GET /api/patients/<vikram-id>/visits  →  200 OK, 1 visit returned
```
Confirmed in-browser: signed in as Vikram, loaded Asha's full visit history by pasting her id.

**Fix (hardened).** Every request runs as the restricted `medledger_portal` role with only the user's id set; Postgres row-level security decides which rows are visible, and the route returns **404** (not 403) for records the user can't see, so ids can't be probed.
```
GET /api/patients/<vikram-id>/visits  →  404 Not Found
```

### 2. Stored XSS (High)

**OWASP:** A03:2021 Injection.

**v0.** Visit notes are stored verbatim and the page renders them with `innerHTML`. A note of
`<img src=x onerror="document.title='XSS-FIRED'">` executes when any user views that patient.
Confirmed in-browser: `window.__xssFired === true`, tab title changed to `XSS-FIRED`.

**Fix (hardened).** Two independent layers: the UI builds every node with `textContent` (the payload shows as inert text), and a strict Content-Security-Policy with no `unsafe-inline` would block injected script even if a sink were missed. The same stored note renders as text on the hardened build — verified against the identical database rows.

### 3. Cross-site request forgery (High)

**OWASP:** A01:2021 Broken Access Control.

**v0.** No Origin check, and form-encoded bodies are accepted, so a cross-site auto-submitting `<form>` performs state-changing writes with the victim's cookie.
```
POST /api/patients/<id>/visits  (Origin: https://evil.example, form body)  →  201 Created
```

**Fix (hardened).** State-changing requests must be `application/json` (a cross-site form can't send that content type without a CORS preflight, which is refused) and, when an Origin header is present, it must match the site. Cross-origin write → **403**.

### 4. Weak session management (High)

**OWASP:** A07:2021 Identification and Authentication Failures.

**v0.** Tokens are a predictable counter (`sess-1002`), held in memory in the clear, in a cookie that is not `HttpOnly`, not `SameSite`, and never expires. A guessed or stolen token is a full account takeover.

**Fix (hardened).** 256-bit random tokens, stored only as a SHA-256 hash, in an `HttpOnly; SameSite=Strict` cookie with an 8-hour expiry; logout deletes the server-side session.

### 5. Missing security headers (Medium)

**OWASP:** A05:2021 Security Misconfiguration.

**v0.** No CSP, HSTS, `X-Content-Type-Options`, or framing protection.

**Fix (hardened).** Strict CSP (`script-src 'self'`, no inline), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, and HSTS when served over TLS.

### 6. Verbose error messages (Medium)

**OWASP:** A05:2021 Security Misconfiguration.

**v0.** A malformed id makes Postgres throw and the raw error (SQL text, file paths, stack frames) is returned to the client — useful reconnaissance for an attacker.

**Fix (hardened).** Input is validated (a bad UUID is a **400** before any query), and unexpected errors are logged server-side and returned to the client as a generic `{"error":"internal error"}`.

### 7. No brute-force protection (Medium)

**OWASP:** A07:2021 Identification and Authentication Failures.

**v0.** Unlimited password guesses; eight wrong attempts still return `401`.

**Fix (hardened).** After 5 failed sign-ins for an account within 15 minutes, further attempts are blocked with `429` for the window, and the block is recorded in the audit ledger. (Known limit: this is per-account; production should add per-IP limits and a CAPTCHA/step-up to avoid targeted lockout — see the README.)

---

## Reproducing

```bash
# Automated: runs all 6 HTTP-observable probes against both builds.
createdb medledger_pentest
DATABASE_URL=postgres:///medledger_pentest node scripts/pentest.ts

# As an assertion suite (v0 exploitable, hardened fixed):
npm run test:db

# Manual stored-XSS / IDOR demo:
createdb medledger_dev && DATABASE_URL=postgres:///medledger_dev npm run db:schema && DATABASE_URL=postgres:///medledger_dev npm run db:seed
DATABASE_URL=postgres:///medledger_dev npm run portal       # hardened, :3000
DATABASE_URL=postgres:///medledger_dev npm run portal:v0    # vulnerable, :3200 (needs ALLOW_VULNERABLE=1, set by the script)
```

## Residual risk / out of scope

- Lockout is per-account and can be abused for targeted denial of service; add per-IP throttling and step-up auth.
- Redaction on export is pattern-based (structured identifiers), not names/addresses in free text.
- No TLS in the demo; HSTS and `Secure` cookies switch on with `COOKIE_SECURE=1` behind a TLS terminator.
- Dependency and transport security, and the production database-user hardening noted in the README, were not part of this application-layer audit.
