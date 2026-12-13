# VibeShield API Documentation

Base URL (local): `http://localhost:4000`

## Health
- `GET /health` — Service health check.

## Authentication & Sessions
- `POST /api/auth/register` — Register user, create default organization, issue HTTP-only session cookie.
- `POST /api/auth/login` — Authenticate with email/password (+ optional `totpCode` when MFA enabled).
- `POST /api/auth/logout` — Revoke active session and clear cookie.
- `GET /api/auth/me` — Return current user, active organization, role, and memberships.
- `POST /api/auth/mfa/setup` — Generate TOTP secret (encrypted at rest).
- `POST /api/auth/mfa/verify` — Verify TOTP code and enable MFA.
- `POST /api/auth/webauthn/register` — Register WebAuthn/passkey credential metadata.

## Organizations & Tokens
- `POST /api/orgs` — Create organization.
- `POST /api/orgs/switch` — Switch active organization (membership verified).
- `GET /api/orgs/members` / `POST /api/orgs/members` — List/manage members and RBAC roles.
- `POST /api/orgs/kill-switch` — Activate/deactivate emergency integration kill switch.
- `GET /api/tokens`, `POST /api/tokens`, `DELETE /api/tokens/:id` — Manage scoped CLI/MCP API tokens.

## Projects, Scans, Findings & Security Passport
- `GET /api/projects`, `POST /api/projects`, `GET /api/projects/:projectId`, `DELETE /api/projects/:projectId`
- `POST /api/projects/:projectId/scan` — Run repository scan via `@vibeshield/scanner-core`.
- `GET /api/projects/:projectId/passport` — Generate downloadable JSON Security Passport.
- `GET /api/scans` — List scan history.
- `GET /api/findings`, `PATCH /api/findings/:findingId` — List and triage findings.

## AutoFix Remediation
- `GET /api/remediations`
- `POST /api/remediations/propose` — Create patch proposal.
- `POST /api/remediations/:id/verify-rescan` — Apply patch in disposable workspace and rescan before/after.
- `POST /api/remediations/:id/approve` — Human approval gate (requires `rescan_passed` and `remediation:approve`).

## Integrations, Policies, Monitoring & Audit
- `GET /api/integrations`, `POST /api/integrations`, `POST /api/integrations/:id/audit`, `DELETE /api/integrations/:id`
- `GET /api/policies`, `PATCH /api/policies`
- `GET /api/monitoring`, `POST /api/monitoring`, `POST /api/monitoring/:id/check`
- `GET /api/notifications`, `POST /api/notifications/:id/read`
- `GET /api/audit-events`
- `GET /api/github/installations`, `POST /api/github/installations`
- `POST /api/webhooks/github` — HMAC-SHA256 verified webhook receiver with replay protection.
