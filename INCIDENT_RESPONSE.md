# Incident Response Runbook

1. **Emergency Containment**: Activate the Organization Kill Switch (`POST /api/orgs/kill-switch`) to halt cloud audits and integration activity.
2. **Session & Token Revocation**: Revoke compromised sessions (`POST /api/auth/logout` or DB `sessions.revoked_at`) and API tokens (`DELETE /api/tokens/:id`).
3. **Credential Rotation**: Rotate `SESSION_SECRET`, `ENCRYPTION_MASTER_KEY`, and any exposed GitHub/cloud provider tokens.
4. **Audit Review**: Inspect `audit_events` (`GET /api/audit-events`) for unauthorized access or privilege changes.
