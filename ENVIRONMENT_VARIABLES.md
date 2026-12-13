# Environment Variables

See [.env.example](./.env.example) for the full template. Never commit `.env` files or real credentials.

| Variable | Description | Safe Placeholder |
|---|---|---|
| `NODE_ENV` | Runtime mode (`development`, `test`, `production`) | `development` |
| `PORT` | API server port | `4000` |
| `DASHBOARD_URL` | Allowed CORS origin for dashboard | `http://localhost:3000` |
| `DB_DRIVER` | `pglite` (zero-Docker) or `postgres` | `pglite` |
| `PGLITE_DATA_DIR` | Local directory for PGlite data | `.pglite-data` |
| `DATABASE_URL` | PostgreSQL connection string (when `DB_DRIVER=postgres`) | `postgresql://vibeshield:CHANGE_ME_LOCAL_ONLY@localhost:5432/vibeshield` |
| `SESSION_SECRET` | Cookie signing secret (32+ bytes hex) | `REPLACE_WITH_64_HEX_CHARS` |
| `ENCRYPTION_MASTER_KEY` | AES-256-GCM envelope key (64 hex chars) | `REPLACE_WITH_64_HEX_CHARS` |
| `GITHUB_WEBHOOK_SECRET` | GitHub App webhook HMAC secret | `REPLACE_WITH_WEBHOOK_SECRET` |
| `GITHUB_APP_ID` | GitHub App numeric ID | `""` |
| `GITHUB_PRIVATE_KEY_PEM` | GitHub App private key PEM | `""` |
