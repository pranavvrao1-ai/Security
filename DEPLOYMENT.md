# Deployment Guide

1. Provision managed PostgreSQL 16 (with RLS) and Redis 7.
2. Configure `SESSION_SECRET` and `ENCRYPTION_MASTER_KEY` via Cloud KMS / Secrets Manager.
3. Deploy `apps/api` behind a WAF/TLS reverse proxy with `NODE_ENV=production`.
4. Deploy `apps/dashboard` with `NEXT_PUBLIC_API_URL` pointing to the API.
5. Run scanner workers using `infrastructure/docker/scanner.Dockerfile` in isolated microVMs/containers (`--network=none`, `--cap-drop=ALL`, read-only rootfs).
