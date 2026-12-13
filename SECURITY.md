# VibeShield Security Policy

## Security Architecture Priorities

VibeShield treats itself as a high-value target. Compromise of VibeShield could expose customer repository metadata, findings, or cloud integration scopes.

### Core Controls Implemented

1. **Tenant Isolation**:
   - Organization ID is derived exclusively from authenticated user membership, never trusted from unverified client headers or query params without membership validation.
   - PostgreSQL RLS policies enforce `app.current_org_id` session context on tenant tables.
2. **Credential & Secret Protection**:
   - Envelope encryption (AES-256-GCM with per-record IV and auth tag, keyed via `ENCRYPTION_MASTER_KEY` / KMS abstraction) for integration credentials.
   - Automatic secret redaction before storing finding evidence, writing logs, or sending context to AI providers.
   - `.env` files, private keys, and local databases excluded via `.gitignore`.
3. **API & Webhook Hardening**:
   - Strict Zod/Fastify schema validation on all inputs and request body size limits.
   - Per-IP and per-user rate limiting.
   - SSRF protection blocking loopback, RFC1918 private networks, link-local (`169.254.0.0/16`), and cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`) before outbound requests.
   - GitHub webhook HMAC-SHA256 signature verification (`X-Hub-Signature-256`) using constant-time comparison and delivery ID replay protection.
4. **Execution Isolation**:
   - No customer code is `eval`/`require`/`import`-ed in the API process.
   - Scanners run with scrubbed environment variables and timeouts in disposable directories.
5. **AI & Prompt-Injection Defense**:
   - Repository files, READMEs, comments, and scanner outputs are treated as untrusted data.
   - MCP server exposes only narrow, argument-validated tools with no unrestricted shell execution.
   - AI remediation proposals are never self-certified; deterministic rescans verify fixes.

## Supported Disclosure & Incident Response

See [INCIDENT_RESPONSE.md](./INCIDENT_RESPONSE.md) for emergency kill-switch, credential rotation, and containment procedures.
