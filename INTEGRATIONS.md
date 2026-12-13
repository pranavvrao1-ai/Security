# Integrations

## GitHub App (`packages/github-integration`)
- **Default Read-Only Permissions**: `contents: read`, `metadata: read`, `pull_requests: read`, `checks: write`
- **AutoFix Enabled Permissions**: `contents: write`, `pull_requests: write`
- **Capabilities**: Raw-body HMAC-SHA256 `X-Hub-Signature-256` webhook verification, `webhook_deliveries` replay protection, GitHub App RS256 JWT generation, installation token exchange (`exchangeInstallationToken`), check-run reporting (`createCheckRun`), and PR creation (`createRemediationPullRequest`).
- **Live Verification Status**: Tested via unit/integration tests; live GitHub App testing requires `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY_PEM`, and `GITHUB_WEBHOOK_SECRET`.

## Cloud & Backend Connectors (`packages/integrations`)
- **Supabase** (implemented, read-only): Probes PostgREST root exposure using `safeOutboundFetch` (SSRF-pinned).
- **Vercel** (implemented, read-only): Inspects project preview deployment protection via Vercel API.
- **Cloudflare** (implemented, read-only): Inspects zone SSL/TLS encryption mode via Cloudflare API.
- **Firebase** (implemented, static/emulator-ready): Inspects Firestore rules for wildcard `if true;` access.
- **AWS / GCP / Render**: Explicitly return `not_applicable` / `unverified` (never fabricated as passing).
