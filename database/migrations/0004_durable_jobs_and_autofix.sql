-- 0004: Durable Scan Jobs Queue, Worker Heartbeats, Dead-Letter, and AutoFix PR Tracking

CREATE TABLE IF NOT EXISTS scan_jobs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  scan_id TEXT REFERENCES scans(id) ON DELETE CASCADE,
  idempotency_key TEXT NOT NULL,
  signed_payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued', -- queued | claimed | running | completed | failed | dead_letter | cancelled
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  worker_id TEXT,
  heartbeat_at TIMESTAMPTZ,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (organization_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_scan_jobs_org_status ON scan_jobs(organization_id, status);

ALTER TABLE scan_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_jobs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_scan_jobs ON scan_jobs;
CREATE POLICY tenant_isolation_scan_jobs ON scan_jobs
  USING (NULLIF(current_setting('app.current_org_id', true), '') IS NOT NULL AND organization_id = current_setting('app.current_org_id', true))
  WITH CHECK (NULLIF(current_setting('app.current_org_id', true), '') IS NOT NULL AND organization_id = current_setting('app.current_org_id', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON scan_jobs TO vibeshield_app;
