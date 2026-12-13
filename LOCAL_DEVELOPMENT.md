# Local Development Guide

## Prerequisites
- Node.js `>= 20` (tested on `v24.22.1`)
- Optional: Docker & Docker Compose (for PostgreSQL 16 + Redis 7 + containerized scanner worker)
- Optional: `gitleaks`, `semgrep`, `osv-scanner`, `trivy` on PATH for external binary scanning

## Zero-Docker Quick Start (PGlite PostgreSQL WASM)
1. Install dependencies:
   ```bash
   npm install
   ```
2. Build all workspaces:
   ```bash
   npm run build
   ```
3. Run database migrations:
   ```bash
   npm run db:migrate
   ```
4. Start the API and Dashboard in separate terminals:
   ```bash
   npm run dev:api
   npm run dev:dashboard
   ```
5. Open `http://localhost:3000` in your browser.

## Docker Compose Stack (PostgreSQL + Redis)
```bash
docker compose up -d postgres redis
DB_DRIVER=postgres DATABASE_URL=postgresql://vibeshield:vibeshield_local_dev@localhost:5432/vibeshield npm run db:migrate
```
