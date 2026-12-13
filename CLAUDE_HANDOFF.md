# Claude Code Handoff Document

See [BUILD_STATUS.md](./BUILD_STATUS.md) and [CLAUDE_AUDIT_RESULTS.md](./CLAUDE_AUDIT_RESULTS.md) for full details.

## Exact Owner Actions Required
1. **Approve Push / Run CI**: Review local `development` commits and approve pushing to `origin/development` (or run `docker compose up -d postgres redis` in a Docker/Linux environment) to execute `real-postgres-rls.test.ts`, `bullmq-redis.test.ts`, `semgrep==1.106.0`, and `OWASP ZAP` against real PostgreSQL 16 and Redis 7.
2. **Configure Live Credentials**: Supply GitHub App, Cloud KMS (`aws-kms`/`gcp-kms`/`vault-transit`), and cloud connector read-only credentials in `.env`.
3. **Production Sandbox & Pentest**: Deploy scanner workers on gVisor (`runsc`) or Firecracker microVMs and complete an independent third-party penetration test before customer launch.
