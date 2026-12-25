# Security

What the code does today. Reporting: [SECURITY.md](../../SECURITY.md).

## Accounts

- JWT access and refresh tokens; passwords hashed with bcrypt.
- Only an admin can create accounts. Roles are checked on the server.
- Admins do everything, including containment. Operators and security analysts
  read alerts, chains and containment, and triage alerts. Auditors read the audit
  log. Everyone sees the dashboard totals.
- Accounts lock after repeated failed logins (`LOCKOUT_THRESHOLD`, 5).
- SSO sign-ins finish only in the browser that began them, once, within ten
  minutes. SAML sign-ins started at the provider are refused.
- SSO and SCIM create accounts in the default tenant. They are refused unless
  `DEFAULT_TENANT_ID` and `BOOTSTRAP_TENANT_ID` are the same.
- TOTP secrets are encrypted with AES-256-GCM under `SENTINEL_SECRET_KEK`.
  This is one application key: no KMS or per-tenant keys. SSO config columns
  are plaintext and unused.

## Exposure

- Console and API listen on 127.0.0.1 unless `SENTINEL_BIND_ADDRESS` is set.
- There is no TLS, neither outside nor between services. Put a TLS proxy in
  front before exposing anything.

## Acting on the host

See [Containment](enforcement.md). Actions need a signed-in admin, are
reversible and expire. Model output never reaches enforcement without approval.
`node-responder` has three capabilities and no network listener. The `exec-tap`
sensor, where used, is privileged.

## Data

- Tenant tables use Postgres row-level security. The migration role, used by
  several workers, bypasses it.
- Common secret formats are masked in stored command arguments, best effort.

## Audit log

The app role `sentinel_app` may only `INSERT` and `SELECT` on `audit_log`. Each
row stores a digest; a workflow can publish signed daily Merkle roots, which
needs [activation](audit-ledger-activation.md). Without published roots, do not
claim tamper evidence. Verify with `scripts/verify_audit_chain.py`.

## Changes

Changes to audit schemas and row-level security need the trailers checked by
`audit-schema-guard`. This is an automated review gate, not two-person control.
