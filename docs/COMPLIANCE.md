# Compliance roadmap

A realistic path from this prototype to a product that could handle real patient data. The honest headline:
**the code is a prerequisite, not the finish line.** Most of what remains is program, legal, and third-party
work, not engineering. Until it's done, MedLedger runs on synthetic data only.

Status legend: ✅ built in this repo · 🟡 partial / needs productionising · ⬜ not started (program/legal/infra).

## HIPAA Security Rule (US) — technical safeguards

| Safeguard (45 CFR §164.312) | Status | Where / what's needed |
|---|---|---|
| Access control — unique user ID | ✅ | Per-user accounts; RLS keys off `app.user_id` |
| Access control — least privilege | ✅ | Restricted DB role; RLS; column grants |
| Emergency access ("break-glass") | ✅ | Reason-required, time-boxed, logged (`db/portal.sql`) |
| Automatic logoff | ✅ | Session idle + absolute timeouts |
| Audit controls | ✅ | Tamper-evident ledger of every access |
| Integrity — detect alteration | ✅ | Hash chain + signed checkpoints |
| Authentication | ✅ | scrypt(+pepper), TOTP 2FA |
| Transmission security | 🟡 | App supports HTTPS/HSTS/secure cookies; TLS termination + config is deployment work |
| Encryption at rest | 🟡 | Field-level AES-GCM primitive built; DB/disk encryption + key lifecycle (KMS) is infra |

**Administrative & physical safeguards** (risk analysis, workforce training, contingency plan, facility
controls) are ⬜ — organisational, not code.

## India DPDP Act 2023 + ABDM

| Requirement | Status | Notes |
|---|---|---|
| Purpose limitation & consent records | ⬜ | Need a consent store and purpose tagging on access |
| Data minimisation | 🟡 | Ledger stores digests not PHI; exports redact identifiers |
| Right to erasure vs. audit retention | ✅ (design) | Record/proof split + crypto-shredding — `docs/DATA-RETENTION.md` |
| Security safeguards | ✅ | As above |
| Breach notification | ⬜ | Need an incident-response runbook and notification workflow |
| ABDM (ABHA, HIE-CM) integration | ⬜ | Certification + sandbox onboarding |

## SOC 2 (Type II) — the usual buyer ask

SOC 2 is mostly **evidence over time** of operating controls, not features.

- ✅ Logical access, change management (CI/reviews), encryption primitives, audit logging.
- 🟡 Monitoring/alerting (DLP alerts exist; need SIEM + on-call), vulnerability management (Dependabot/CodeQL in
  CI; need a documented SLA and tracking).
- ⬜ Policies (infosec, access, incident response, vendor management), a risk assessment, HR controls, a
  3–12 month audit window, and an external auditor.

## What to do, in order

1. **Make the deliberately vulnerable build un-shippable in prod** — it already refuses to start without a flag
   and binds to loopback; keep it out of any deployment image. ✅
2. **Stand up real infrastructure**: managed Postgres with encryption at rest, TLS everywhere, secrets in a
   manager/KMS, backups + tested restore, a WAF/CDN. ⬜
3. **Move the signing key to a KMS/HSM** and publish the public key for independent verification. 🟡 (signer
   abstraction is ready)
4. **Write the policies and run a risk assessment** (infosec, access, IR, vendor, retention). ⬜
5. **Commission a third-party penetration test** and remediate. ⬜
6. **Sign BAAs/DPAs** with any customer before touching real data; appoint a DPO where required. ⬜
7. **Begin a SOC 2 Type II** (or ISO 27001) observation window with an external auditor. ⬜
8. **Pilot** with 2–3 design partners on de-identified or consented data under agreement. ⬜

## Where this project genuinely helps

The engineering controls above are the ones teams most often get wrong or skip, and they're the costly part to
retrofit. Having tamper-evident audit, enforced least-privilege, DLP, and independent verification already built
is a real head start — it just has to be wrapped in the program, legal, and infrastructure work that no codebase
can provide on its own.
