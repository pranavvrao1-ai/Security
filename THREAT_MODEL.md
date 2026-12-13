# VibeShield Threat Model

## 1. Assets to Protect

| Asset | Sensitivity | Impact if Compromised |
|---|---|---|
| Customer integration tokens (GitHub, Supabase, Vercel, Cloudflare) | Critical | Unauthorized repo/cloud read or write access |
| Customer source code & scan workspaces | High | IP leakage, secret discovery |
| Vulnerability findings & Security Passports | High | Disclosure of exploitable weaknesses |
| User sessions, MFA secrets, WebAuthn credentials | Critical | Account takeover, cross-tenant breach |
| Control-plane signing & encryption keys | Critical | Full platform compromise |

## 2. Trust Boundaries

1. **Public Internet <-> API / Dashboard**: Untrusted HTTP traffic, potential XSS, CSRF, brute-force, SSRF, injection.
2. **Tenant A <-> Tenant B**: Strict logical + database RLS boundary.
3. **Control Plane <-> Execution Plane (Workers)**: Workers process untrusted customer code; workers must not hold control-plane DB credentials or other tenants' tokens.
4. **AI / MCP Agent <-> Host / Repositories**: Repository text may contain prompt injections attempting to exfiltrate secrets or invoke destructive tools.
5. **GitHub / Cloud Webhooks <-> API**: Spoofed or replayed webhook payloads.

## 3. Threats & Mitigations

| Threat | Mitigation | Verification |
|---|---|---|
| Cross-tenant IDOR (Tenant A reads Tenant B findings/projects) | Membership middleware + `orgId` scoped queries + PostgreSQL RLS | Automated tenant-isolation test suite |
| Malicious repo triggers RCE during scan | Static analysis only; no `npm install` or lifecycle scripts; scrubbed env; Docker `--network=none` | Adversarial repo fixture tests |
| Prompt injection in `README.md` or code comments | Untrusted data framing; narrow MCP tools; no shell tool; deterministic rescan gate | Prompt-injection test suite |
| SSRF via Monitoring URL or Webhook target | URL scheme allowlist (`https:`/`http:`), DNS resolution check + private/link-local/metadata IP block | SSRF unit & integration tests |
| Webhook replay / forgery | HMAC-SHA256 constant-time check + `delivery_id` uniqueness table | GitHub webhook test suite |
| Secret leakage in logs or findings | Regex + entropy redaction (`redactSecret`) before persistence & logging | Redaction unit tests |
| Unauthorized AutoFix PR or prod change | Explicit human approval gate required before PR creation or sensitive changes | AutoFix workflow tests |

## 4. Residual Risks (Must Be Addressed Before Public Launch)

- Local Windows/non-containerized execution uses OS process isolation rather than gVisor/Firecracker microVMs; production deployment must use hardened container/microVM runtime.
- External KMS (AWS KMS / GCP KMS / HashiCorp Vault) is abstracted behind `KeyManagementProvider`; local mode uses env-supplied master key.
- Independent third-party penetration test is required before general availability.
