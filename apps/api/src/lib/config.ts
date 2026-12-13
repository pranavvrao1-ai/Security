import crypto from "node:crypto";

// Ephemeral fallback secrets for zero-config local dev/test ONLY.
// In production, env vars are strictly required.
const EPHEMERAL_SESSION_SECRET = crypto.randomBytes(32).toString("hex");
const EPHEMERAL_MASTER_KEY = crypto.randomBytes(32).toString("hex");
const EPHEMERAL_CSRF_SECRET = crypto.randomBytes(32).toString("hex");

export function getConfig() {
  const isProd = process.env.NODE_ENV === "production";
  const sessionSecret = process.env.SESSION_SECRET || (isProd ? "" : EPHEMERAL_SESSION_SECRET);
  const encryptionMasterKey =
    process.env.ENCRYPTION_MASTER_KEY || (isProd ? "" : EPHEMERAL_MASTER_KEY);
  const csrfSecret = process.env.CSRF_SECRET || (isProd ? "" : EPHEMERAL_CSRF_SECRET);

  if (isProd && (!sessionSecret || !encryptionMasterKey || !csrfSecret)) {
    throw new Error("SESSION_SECRET, ENCRYPTION_MASTER_KEY, and CSRF_SECRET must be set in production");
  }

  return {
    port: Number(process.env.PORT ?? 4000),
    isProd,
    dashboardUrl: process.env.DASHBOARD_URL ?? "http://localhost:3000",
    sessionSecret,
    encryptionMasterKey,
    csrfSecret,
    githubWebhookSecret: process.env.GITHUB_WEBHOOK_SECRET ?? "",
    githubAppId: process.env.GITHUB_APP_ID ?? "",
    githubPrivateKeyPem: process.env.GITHUB_PRIVATE_KEY_PEM ?? "",
    scannerTimeoutMs: Number(process.env.SCANNER_TIMEOUT_MS ?? 60_000),
  };
}
