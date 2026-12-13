-- 0002: Strict Transaction-Scoped RLS + WebAuthn Challenges

-- 1. WebAuthn challenges table for cryptographic passkey registration & login
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  challenge TEXT NOT NULL,
  flow_type TEXT NOT NULL, -- 'registration' | 'authentication'
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Enforce FORCE ROW LEVEL SECURITY and strict USING + WITH CHECK policies
DO $$
DECLARE
  t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'projects', 'github_installations', 'scans', 'findings',
    'remediations', 'integrations', 'policies', 'monitoring_targets',
    'notifications', 'audit_events', 'api_tokens'
  ]
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_%I ON %I', t, t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation_%I ON %I ' ||
      'USING (NULLIF(current_setting(''app.current_org_id'', true), '''') IS NOT NULL AND organization_id = current_setting(''app.current_org_id'', true)) ' ||
      'WITH CHECK (NULLIF(current_setting(''app.current_org_id'', true), '''') IS NOT NULL AND organization_id = current_setting(''app.current_org_id'', true))',
      t, t
    );
  END LOOP;
END $$;

-- 3. Create non-superuser application role for RLS verification & least-privilege DB access
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vibeshield_app') THEN
    CREATE ROLE vibeshield_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO vibeshield_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vibeshield_app;
