# VibeShield Database Schema

Schema source of truth:
- SQL Migration: [0001_init.sql](./database/migrations/0001_init.sql)
- Drizzle ORM Schema: [schema.ts](./apps/api/src/db/schema.ts)

## Tables
- **Identity & Auth**: `users`, `sessions`, `webauthn_credentials`, `api_tokens`
- **Multi-Tenancy**: `organizations`, `memberships` (`owner`, `security_admin`, `developer`, `reviewer`, `auditor`)
- **Projects & Scanning**: `projects`, `scans`, `findings` (deduplicated by `(project_id, fingerprint)` with `first_seen_at`/`last_seen_at`)
- **Remediation**: `remediations` (tracks `pre_scan_summary_json`, `post_scan_summary_json`, `approved_by`, `approved_at`)
- **GitHub & Cloud**: `github_installations`, `webhook_deliveries`, `integrations` (stores `encrypted_credentials_json` via AES-256-GCM)
- **Governance & Runtime**: `policies`, `monitoring_targets`, `notifications`, `audit_events`

## Row-Level Security (RLS)
PostgreSQL RLS is enabled on all 11 tenant-scoped tables using `app.current_org_id` as an additional defense-in-depth barrier alongside API membership middleware.
