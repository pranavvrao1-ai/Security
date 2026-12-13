# VibeShield

**Complete-lifecycle security autopilot for AI-built applications.**

> "You build the application. VibeShield protects it."

VibeShield is a security-first SaaS platform, developer CLI, MCP server, and isolated scanning engine designed to protect applications built with AI coding tools (Claude Code, Cursor, Lovable, Bolt, Replit, GitHub Copilot, VS Code, and others).

## Honest Security Promise

No platform can guarantee 100% security or immunity to all vulnerabilities. VibeShield is engineered to make compromise difficult, minimize privileges, isolate untrusted execution, detect risks with deterministic evidence, support safe remediation, and preserve auditability. All scan results distinguish **verified**, **inferred**, **unverified**, and **not-applicable** checks.

## Architecture Overview

VibeShield enforces strict separation between the **Control Plane** and the **Execution Plane**:

- **Control Plane** (`apps/api`, `apps/dashboard`, `packages/*`): Authentication (Argon2id, sessions, TOTP MFA, WebAuthn foundation), multi-tenant RBAC, PostgreSQL + Drizzle ORM + RLS, policy engine, findings intelligence, GitHub App integration, cloud connector broker, and audit logging.
- **Execution Plane** (`workers/*`): Disposable, isolated scanner workers (Gitleaks, Semgrep, OSV-Scanner, Trivy, OWASP ZAP foundation, and deterministic custom rules) with no direct access to control-plane databases or multi-tenant secrets.
- **Developer Tools** (`apps/cli`, `packages/mcp-server`): Local CLI (`vibeshield scan`, `secrets`, `dependencies`, `config`, `report`, `fix`, `status`) and constrained MCP server for AI coding agents.

## Repository Layout

```text
Security/
├── apps/
│   ├── api/                 # Fastify REST API (Control Plane)
│   ├── dashboard/           # Next.js + Tailwind + Recharts UI
│   └── cli/                 # TypeScript CLI (vibeshield)
├── packages/
│   ├── shared-types/        # Common schemas, findings model, RBAC types
│   ├── scanner-core/        # Deterministic rule engine & binary runner
│   ├── security-rules/      # Custom VibeShield rules (Secrets, Auth, DB, Web, AI/MCP)
│   ├── policy-engine/       # Policy evaluation & release gates
│   ├── github-integration/  # GitHub App auth, webhook verification, PR checks
│   ├── integrations/        # Cloud connectors (Supabase, Vercel, Cloudflare, Firebase)
│   └── mcp-server/          # Constrained MCP server for Claude Code & Cursor
├── workers/
│   ├── repository-scanner/  # Python/Node isolated worker orchestrator
│   ├── remediation-worker/  # Isolated AutoFix branch, patch & rescan worker
│   └── monitoring-worker/   # Continuous watch (headers, HTTPS, drift, advisories)
├── database/                # Drizzle schema, migrations, RLS SQL, seeds
├── infrastructure/          # Dockerfiles, seccomp/isolation profiles, deployment
├── tests/                   # Unit, integration, tenant-isolation, adversarial & 50+ fixtures
└── docs/                    # Architecture, Threat Model, API, DB, Testing, Runbooks
```

## Quick Start (Local Development)

See [LOCAL_DEVELOPMENT.md](./LOCAL_DEVELOPMENT.md) for full instructions.

```bash
npm install
npm run db:migrate
npm run dev
```

## Documentation

- [ARCHITECTURE.md](./ARCHITECTURE.md)
- [SECURITY.md](./SECURITY.md)
- [THREAT_MODEL.md](./THREAT_MODEL.md)
- [API_DOCUMENTATION.md](./API_DOCUMENTATION.md)
- [DATABASE_SCHEMA.md](./DATABASE_SCHEMA.md)
- [LOCAL_DEVELOPMENT.md](./LOCAL_DEVELOPMENT.md)
- [TESTING.md](./TESTING.md)
- [ENVIRONMENT_VARIABLES.md](./ENVIRONMENT_VARIABLES.md)
- [BUILD_STATUS.md](./BUILD_STATUS.md)
- [CLAUDE_HANDOFF.md](./CLAUDE_HANDOFF.md)
