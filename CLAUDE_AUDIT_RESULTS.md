# Claude Code Audit Results & Remediation Log

## 1. Workspace Inspection
- **Branch**: `development` (`main` untouched; nothing pushed).
- **Bundle Check**: Found `.audit-snapshot.bundle` at workspace root (`6c7d206`, identical to current `HEAD`). Claude Code's separate working-copy patches were not present in the bundle, so all fixes below were independently implemented and verified in this workspace.

## 2. Audit Findings Reproduced & Fixed

| Area | Defect Reproduced | Fix Implemented | Regression Test |
|---|---|---|---|
| **A. PostgreSQL RLS & Role Separation** | `docker-compose.yml` used superuser `vibeshield`; no `NOBYPASSRLS` runtime role vs migration owner separation. | Added [0003_role_separation_and_hardening.sql](database/migrations/0003_role_separation_and_hardening.sql) (`vibeshield_app` with `LOGIN NOSUPERUSER NOBYPASSRLS`), updated `docker-compose.yml` & `.env.example` (`MIGRATION_DATABASE_URL` vs `DATABASE_URL`), wrapped remaining tenant queries in `withTenantTx`. | [rls-postgres.test.ts](tests/security/rls-postgres.test.ts) |
| **B. SSRF Bypass (IPv4-mapped IPv6, DNS Rebinding, Redirects)** | Hex/compressed IPv4-mapped IPv6 (`::ffff:7f00:1`, `::ffff:a9fe:a9fe`), NAT64, 6to4, DNS rebinding TOCTOU, and `3xx` redirects were not blocked/pinned. | Rewrote [ssrf.ts](packages/shared-types/src/ssrf.ts) with full 8-group IPv6 parser + `safeOutboundFetch` (DNS IP pinning + manual redirect validation per hop). Wired into monitoring & Supabase adapter. | [security-controls.test.ts](tests/unit/security-controls.test.ts) |
| **C. Cryptography (AAD & Keyring)** | AES-256-GCM lacked AAD binding, explicit 16-byte tag assertion, and keyring rotation. | Updated [crypto.ts](packages/shared-types/src/crypto.ts) with `aad`, `authTagLength: 16`, `Keyring`, and `rotateEnvelope()`. Bound AAD to MFA secrets & integration credentials. | [security-controls.test.ts](tests/unit/security-controls.test.ts) |
| **D. Auth, Fallback, Scopes & MFA Replay** | Invalid `Authorization` header fell back to session cookie; API token scopes ignored; TOTP codes could be replayed within 30s; non-owners could assign `owner`. | Fixed [auth.ts](apps/api/src/lib/auth.ts), [tenancy.ts](apps/api/src/lib/tenancy.ts), and [routes/auth.ts](apps/api/src/routes/auth.ts) (`lastTotpStep`, scope enforcement, owner role guards). | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |
| **E. Mixed Cookie + Bearer CSRF Bypass** | Presence of `Authorization: Bearer` skipped CSRF even when session cookie was present. | Updated [csrf.ts](apps/api/src/lib/csrf.ts): CSRF is only skipped when NO session cookie is present and `Bearer` is used. | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |
| **F. Project & Scanner Routes** | `localPath` allowed when `NODE_ENV !== "production"`; upload paths needed strict null-byte/absolute/1MB checks. | Made `localPath` deny-by-default (`ENABLE_LOCAL_PATH_SCAN=true` required in non-prod) with `fs.realpathSync` symlink checks and strict `files[]` confinement in [projects.ts](apps/api/src/routes/projects.ts). | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |
| **G. AutoFix Constraints** | Proposer could self-approve; approval wasn't bound to verified patch hash; `verify-rescan` didn't verify pre-scan reproduced the finding. | Added `proposedBy` & `verifiedPatchHash`, enforced pre-scan reproduction, blocked proposer self-approval (`403`), and bound approval to `sha256Hex(proposedPatch)` in [remediations.ts](apps/api/src/routes/remediations.ts). | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |
| **H. Integrations & Raw Webhook Body** | Client-asserted `domainVerified: true` accepted; webhook verified `JSON.stringify(body)` instead of raw bytes. | Ignored client `domainVerified` (always `false`), added raw-body JSON parser in [app.ts](apps/api/src/app.ts), wired `safeOutboundFetch`. | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |
| **I. MCP Symlink & Self-Certification** | `resolveSafePath` didn't resolve symlinks; `verify_remediation` returned `verified: true`. | Added `fs.realpathSync` in [mcp-server/src/index.ts](packages/mcp-server/src/index.ts), labelled untrusted data, changed status to `rescan_passed_pending_human_approval`. | [audit-regressions.test.ts](tests/security/audit-regressions.test.ts) |

## 3. Real PostgreSQL, Dependencies & Scanner Availability
- **PostgreSQL 16**: `docker` and `psql` are not installed on this Windows host. All migrations (`0001`–`0004`) and RLS tests were verified on `@electric-sql/pglite` (PostgreSQL WASM); `real-postgres-rls.test.ts` and `bullmq-redis.test.ts` are wired into `.github/workflows/vibeshield-security.yml` with `postgres:16-alpine` and `redis:7-alpine` service containers.
- **Dependency Vulnerabilities**: **0 vulnerabilities** (`npm audit`: 0; `osv-scanner`: 0; `trivy fs`: 0). `drizzle-orm` upgraded to `0.45.4`, `zod` upgraded to `4.6.7` (compatible with `@modelcontextprotocol/sdk@1.32.2`), and `postcss` overridden/updated to `8.5.35` on `next@15.5.29` without unnecessary Next.js major upgrades.
- **External Scanners**: SHA-256-verified `gitleaks v8.24.2`, `osv-scanner v1.9.2`, and `trivy v0.77.0` executed locally with 0 repo leaks, 0 dependency vulnerabilities, and 0 Dockerfile misconfigurations. `semgrep` (`1.106.0`) cannot run natively on Windows (requires Linux/WSL/Docker) and is pinned in `scanner.Dockerfile` and `.github/workflows/vibeshield-security.yml`; `OWASP ZAP` (`runOwaspZapBaseline`) also requires Docker/Linux.

## 4. Remaining Risks Requiring Independent Verification
- Live PostgreSQL 16 `pg.Pool` concurrency & `vibeshield_app` role testing.
- Hardened container/microVM (gVisor/Firecracker) runtime verification for untrusted code execution.
- Browser WebAuthn UI (`@simplewebauthn/browser`) integration in `apps/dashboard`.
- Independent third-party penetration testing before public launch.
