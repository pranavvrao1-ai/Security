# Testing Guide

## Test Suites
- **Unit, SSRF, Crypto & Precision/Recall**: `npm run test:unit` (`tests/unit/security-controls.test.ts`, `tests/unit/precision-recall.test.ts`)
- **Tenant Isolation, PostgreSQL RLS, CSRF, WebAuthn, Auth & Audit Regressions**: `npm run test:security` (`tests/security/rls-postgres.test.ts`, `tests/security/tenant-isolation-and-api.test.ts`, `tests/security/audit-regressions.test.ts`)
- **CLI & MCP Integration**: `npm run test:integration` (`tests/integration/cli-and-mcp.test.ts`)
- **All Suites**: `npm run test:all`

## Fixtures
- **Positive Vulnerable Fixtures** (`tests/fixtures/vulnerable-app/`): 50+ deliberate synthetic vulnerability scenarios covering hardcoded secrets, weak auth, disabled Supabase RLS, wildcard Firebase rules, SQLi, XSS, CORS, disabled TLS verification, SSRF, and unsafe AI/MCP tool execution.
- **Negative Safe Fixtures** (`tests/fixtures/clean-app/`): Safe coding patterns (Stripe publishable keys, parameterized SQL, secure cookies, enabled RLS, restrictive CORS) used to measure false-positive rate and precision.
