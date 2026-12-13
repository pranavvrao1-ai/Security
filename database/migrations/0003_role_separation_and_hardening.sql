-- 0003: PostgreSQL Role Separation (NOBYPASSRLS), AutoFix Patch Hash Binding, and MFA Replay Protection

-- 1. Ensure runtime role exists with LOGIN, NOSUPERUSER, and NOBYPASSRLS (distinct from migration owner)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vibeshield_app') THEN
    CREATE ROLE vibeshield_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'vibeshield_app_local_dev';
  ELSE
    ALTER ROLE vibeshield_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO vibeshield_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO vibeshield_app;
REVOKE CREATE ON SCHEMA public FROM vibeshield_app;

-- 2. AutoFix integrity: bind approval to verified patch hash & prevent proposer self-approval
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS proposed_by TEXT REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS verified_patch_hash TEXT;

-- 3. MFA TOTP replay protection (track last accepted TOTP time-step)
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_totp_step INTEGER;
