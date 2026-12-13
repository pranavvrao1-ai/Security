# VibeShield Architecture

## 1. Design Principles

1. **Control Plane vs. Execution Plane Separation**: The public API and dashboard never execute customer repository code directly. Untrusted code is analyzed in disposable workspaces with strict resource, filesystem, and network controls.
2. **Defense-in-Depth Multi-Tenancy**: Every tenant-scoped resource is isolated by `organization_id` verified from the authenticated session/membership in middleware, scoped in queries, and reinforced with PostgreSQL Row-Level Security (RLS).
3. **Evidence-Based Findings**: Every finding records scanner name, scanner version, rule ID, confidence, redacted evidence, and verification status (`verified`, `inferred`, `unverified`, `not_applicable`).
4. **Least-Privilege Credentials**: Provider tokens are envelope-encrypted, never stored in ordinary logs or AI prompts, and scoped to read-only by default.
5. **Deterministic Verification**: AI may explain findings and propose patches, but deterministic scanners and test suites are the sole authority for verifying remediation.

## 2. System Diagram

```mermaid
flowchart LR
    Dev["Developer / AI Agent (CLI / MCP / IDE)"] -->|HTTPS + Scoped Token| API["Control Plane API (Fastify)"]
    User["Security Admin / Dev (Browser)"] -->|HTTPS + HTTP-only Session| Dash["Dashboard (Next.js)"]
    Dash --> API
    GH["GitHub App (Webhooks)"] -->|HMAC-SHA256 Verified| API
    API --> DB["PostgreSQL + Drizzle + RLS"]
    API --> Queue["Redis / BullMQ (or Local Job Runner)"]
    Queue --> Worker["Execution Plane (Disposable Scanner Workers)"]
    Worker -->|"Signed Job Result (JSON)"| API
    API --> Connectors["Cloud Connectors (Supabase, Vercel, Cloudflare, Firebase)"]
```

## 3. Control Plane

- **Authentication & Sessions**: Argon2id password hashing, HTTP-only `SameSite=Lax` cookies, CSRF protection on state-changing browser requests, TOTP MFA, WebAuthn passkey registration/verification foundation, step-up auth for sensitive actions, and server-side session revocation.
- **RBAC**: Five roles (`owner`, `security_admin`, `developer`, `reviewer`, `auditor`) enforced at route handlers.
- **Intelligence Engine**: Normalizes findings from Gitleaks, Semgrep, OSV-Scanner, Trivy, and VibeShield custom rules; deduplicates by `(project_id, rule_id, file_path, fingerprint)`; preserves `first_seen_at`, `last_seen_at`, and `remediation_history`.
- **Audit Log**: Append-only audit events for auth, memberships, project creation, scans, remediation approvals, integration changes, and emergency kill switches.

## 4. Execution Plane

- **Scanner Orchestrator**: Runs in isolated per-job temporary directories (`mkdtemp`) with `PATH` sanitization, environment scrubbing (no host/control-plane secrets passed to child processes), timeouts, and output size caps.
- **Container / Sandbox Profile**: `infrastructure/docker/scanner.Dockerfile` runs as non-root (`vibeshield`), read-only rootfs, `--cap-drop=ALL`, `--network=none` for static scans, and memory/CPU limits.
- **Untrusted Execution Guard**: Package lifecycle scripts (`npm install` / `postinstall`) are never executed during static scanning.

## 5. Database & Local vs. Production Mode

- **Production / Docker**: PostgreSQL 16 + Redis 7 + BullMQ.
- **Zero-Docker Local Mode**: `@electric-sql/pglite` (in-process PostgreSQL WASM) + in-process async job queue, running the exact same Drizzle schema, SQL migrations, and RLS policies.
