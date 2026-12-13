import crypto from "node:crypto";
import { constantTimeEqualUtf8 } from "@vibeshield/shared-types";

export const GITHUB_APP_PERMISSIONS = {
  readOnlyDefault: {
    contents: "read",
    metadata: "read",
    pull_requests: "read",
    checks: "write",
  },
  remediationEnabled: {
    contents: "write",
    metadata: "read",
    pull_requests: "write",
    checks: "write",
  },
} as const;

/**
 * Verifies GitHub X-Hub-Signature-256 HMAC signature using constant-time comparison.
 */
export function verifyGitHubWebhookSignature(
  rawBody: string | Buffer,
  signatureHeader: string | undefined,
  webhookSecret: string
): boolean {
  if (!signatureHeader || !webhookSecret) return false;
  if (!signatureHeader.startsWith("sha256=")) return false;

  const expected =
    "sha256=" +
    crypto
      .createHmac("sha256", webhookSecret)
      .update(rawBody)
      .digest("hex");

  return constantTimeEqualUtf8(signatureHeader, expected);
}

/**
 * Generates a short-lived GitHub App JWT (RS256, max 10 minutes) for exchanging
 * installation access tokens.
 */
export function createGitHubAppJwt(appId: string, privateKeyPem: string): string {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(
    JSON.stringify({
      iat: now - 60,
      exp: now + 540, // 9 minutes
      iss: appId,
    })
  ).toString("base64url");

  const signingInput = `${header}.${payload}`;
  const signature = crypto.sign("RSA-SHA256", Buffer.from(signingInput), privateKeyPem).toString("base64url");
  return `${signingInput}.${signature}`;
}

export async function exchangeInstallationToken(
  appId: string,
  privateKeyPem: string,
  installationId: string
): Promise<{ token: string; expiresAt: string }> {
  const jwt = createGitHubAppJwt(appId, privateKeyPem);
  const res = await fetch(
    `https://api.github.com/app/installations/${encodeURIComponent(installationId)}/access_tokens`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        Accept: "application/vnd.github+json",
        "User-Agent": "VibeShield-Security-App",
      },
      signal: AbortSignal.timeout(8000),
    }
  );
  if (!res.ok) {
    throw new Error(`GitHub installation token exchange failed: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { token: string; expires_at: string };
  return { token: data.token, expiresAt: data.expires_at };
}

export async function createCheckRun(params: {
  installationToken: string;
  owner: string;
  repo: string;
  headSha: string;
  conclusion: "success" | "failure" | "neutral";
  summary: string;
}): Promise<{ id: number; htmlUrl: string }> {
  const res = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/check-runs`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${params.installationToken}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "VibeShield-Security-App",
      },
      body: JSON.stringify({
        name: "VibeShield Security Gate",
        head_sha: params.headSha,
        status: "completed",
        conclusion: params.conclusion,
        output: {
          title: "VibeShield Security Scan",
          summary: params.summary,
        },
      }),
      signal: AbortSignal.timeout(8000),
    }
  );
  if (!res.ok) {
    throw new Error(`GitHub check-run creation failed: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { id: number; html_url: string };
  return { id: data.id, htmlUrl: data.html_url };
}

export async function createRemediationPullRequest(params: {
  installationToken: string;
  owner: string;
  repo: string;
  title: string;
  headBranch: string;
  baseBranch: string;
  body: string;
}): Promise<{ number: number; htmlUrl: string }> {
  const res = await fetch(
    `https://api.github.com/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/pulls`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${params.installationToken}`,
        Accept: "application/vnd.github+json",
        "Content-Type": "application/json",
        "User-Agent": "VibeShield-Security-App",
      },
      body: JSON.stringify({
        title: params.title,
        head: params.headBranch,
        base: params.baseBranch,
        body: params.body,
      }),
      signal: AbortSignal.timeout(8000),
    }
  );
  if (!res.ok) {
    throw new Error(`GitHub PR creation failed: HTTP ${res.status}`);
  }
  const data = (await res.json()) as { number: number; html_url: string };
  return { number: data.number, htmlUrl: data.html_url };
}
