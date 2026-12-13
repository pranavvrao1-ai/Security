import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import path from "node:path";
import { buildApp } from "../../apps/api/dist/app.js";
import { closeDatabase } from "../../apps/api/dist/db/index.js";

test("Full API security, tenant isolation, AutoFix rescan gate, SSRF, and webhook replay protection", async () => {
  process.env.NODE_ENV = "test";
  process.env.ENABLE_LOCAL_PATH_SCAN = "true";
  process.env.GITHUB_WEBHOOK_SECRET = "test_webhook_secret_xyz";

  const { app } = await buildApp({ pgliteDataDir: ":memory:" });

  try {
    // 1. Register Org A (Alice) and Org B (Bob)
    const regA = await app.inject({
      method: "POST",
      url: "/api/auth/register",
      payload: {
        email: "alice@orga.test",
        password: "StrongPassword123!",
        displayName: "Alice",
        organizationName: "Org A",
      },
    });
    assert.equal(regA.statusCode, 201);
    const cookieA = (regA.headers["set-cookie"] as string[]).join("; ");
    const bodyA = regA.json() as { organization: { id: string }; csrfToken: string };

    const regB = await app.inject({
      method: "POST",
      url: "/api/auth/register",
      payload: {
        email: "bob@orgb.test",
        password: "StrongPassword456!",
        displayName: "Bob",
        organizationName: "Org B",
      },
    });
    assert.equal(regB.statusCode, 201);
    const cookieB = (regB.headers["set-cookie"] as string[]).join("; ");
    const bodyB = regB.json() as { csrfToken: string };

    // 1b. CSRF NEGATIVE TESTS on cookie-authenticated mutations
    const missingCsrf = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { cookie: cookieA },
      payload: { name: "No CSRF" },
    });
    assert.equal(missingCsrf.statusCode, 403);

    const mismatchedCsrf = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { cookie: cookieA, "x-csrf-token": "wrong.token" },
      payload: { name: "Wrong CSRF" },
    });
    assert.equal(mismatchedCsrf.statusCode, 403);

    const forgedCsrf = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: {
        cookie: `${cookieA.split(";")[0]}; vibeshield_csrf=forged.sig`,
        "x-csrf-token": "forged.sig",
      },
      payload: { name: "Forged CSRF" },
    });
    assert.equal(forgedCsrf.statusCode, 403);

    const crossOriginCsrf = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: {
        cookie: cookieA,
        "x-csrf-token": bodyA.csrfToken,
        origin: "https://evil.example",
      },
      payload: { name: "Cross Origin" },
    });
    assert.equal(crossOriginCsrf.statusCode, 403);

    // 2. Alice creates a project in Org A and runs a real scan on vulnerable-app
    const projRes = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { name: "Org A App", framework: "Next.js", aiToolOrigin: "Cursor" },
    });
    assert.equal(projRes.statusCode, 201);
    const projA = projRes.json() as { id: string };

    const scanRes = await app.inject({
      method: "POST",
      url: `/api/projects/${projA.id}/scan`,
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { localPath: path.resolve("tests/fixtures/vulnerable-app") },
    });
    assert.equal(scanRes.statusCode, 200);
    const scanBody = scanRes.json() as {
      findings: Array<{ id: string; ruleId: string }>;
      summary: { findingsCount: number };
    };
    assert.ok(scanBody.summary.findingsCount >= 15);

    // 3. TENANT ISOLATION: Bob (Org B) must NOT be able to read or spoof Org A's resources
    const bobReadProj = await app.inject({
      method: "GET",
      url: `/api/projects/${projA.id}`,
      headers: { cookie: cookieB },
    });
    assert.equal(bobReadProj.statusCode, 404);

    const bobSpoofHeader = await app.inject({
      method: "GET",
      url: "/api/findings",
      headers: {
        cookie: cookieB,
        "x-vibeshield-org-id": bodyA.organization.id,
      },
    });
    assert.equal(bobSpoofHeader.statusCode, 401);

    const bobFindings = await app.inject({
      method: "GET",
      url: "/api/findings",
      headers: { cookie: cookieB },
    });
    assert.equal(bobFindings.statusCode, 200);
    assert.equal((bobFindings.json() as unknown[]).length, 0);

    // 4. AUTOFIX RESCAN GATE: Propose remediation, reject regression, pass clean fix, then approve
    const targetFinding = scanBody.findings.find((f) => f.ruleId === "VS-WEB-003");
    assert.ok(targetFinding, "Expected VS-WEB-003 finding");

    const proposeRes = await app.inject({
      method: "POST",
      url: "/api/remediations/propose",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { findingId: targetFinding.id },
    });
    assert.equal(proposeRes.statusCode, 201);
    const rem = proposeRes.json() as { id: string };

    // Attempt approval BEFORE rescan by proposer -> must be rejected (403 self-approval / 409 not rescanned)
    const prematureApprove = await app.inject({
      method: "POST",
      url: `/api/remediations/${rem.id}/approve`,
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
    });
    assert.equal(prematureApprove.statusCode, 403);

    // Verify-rescan with a regression (introduces eval()) -> must fail
    const badRescan = await app.inject({
      method: "POST",
      url: `/api/remediations/${rem.id}/verify-rescan`,
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: {
        filePath: "tls.ts",
        originalContent: 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
        patchedContent: 'eval("console.log(1)");\n',
      },
    });
    assert.equal(badRescan.statusCode, 200);
    assert.equal((badRescan.json() as { passed: boolean }).passed, false);

    // Verify-rescan with clean patch -> must pass, then approve
    const goodRescan = await app.inject({
      method: "POST",
      url: `/api/remediations/${rem.id}/verify-rescan`,
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: {
        filePath: "tls.ts",
        originalContent: 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
        patchedContent: "// TLS verification remains enabled by default\n",
      },
    });
    assert.equal(goodRescan.statusCode, 200);
    assert.equal((goodRescan.json() as { passed: boolean }).passed, true);

    // Proposer (Alice) cannot self-approve -> 403; add Reviewer (Charlie) to approve
    const selfApprove = await app.inject({
      method: "POST",
      url: `/api/remediations/${rem.id}/approve`,
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
    });
    assert.equal(selfApprove.statusCode, 403);

    const regC = await app.inject({
      method: "POST",
      url: "/api/auth/register",
      payload: {
        email: "charlie@orga.test",
        password: "StrongPassword789!",
        displayName: "Charlie",
        organizationName: "Charlie Org",
      },
    });
    const cookieC = (regC.headers["set-cookie"] as string[]).join("; ");
    const bodyC = regC.json() as { csrfToken: string };
    await app.inject({
      method: "POST",
      url: "/api/orgs/members",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { email: "charlie@orga.test", role: "reviewer" },
    });
    await app.inject({
      method: "POST",
      url: "/api/orgs/switch",
      headers: { cookie: cookieC, "x-csrf-token": bodyC.csrfToken },
      payload: { organizationId: bodyA.organization.id },
    });

    const approveRes = await app.inject({
      method: "POST",
      url: `/api/remediations/${rem.id}/approve`,
      headers: { cookie: cookieC, "x-csrf-token": bodyC.csrfToken },
    });
    assert.equal(approveRes.statusCode, 200);
    assert.equal((approveRes.json() as { findingStatus: string }).findingStatus, "verified_fixed");

    // 5. SSRF PROTECTION on monitoring target
    const ssrfRes = await app.inject({
      method: "POST",
      url: "/api/monitoring",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: {
        projectId: projA.id,
        url: "http://169.254.169.254/latest/meta-data/",
      },
    });
    assert.equal(ssrfRes.statusCode, 400);

    // 5b. API Bearer Token preserves CLI/MCP mutations without CSRF
    const tokRes = await app.inject({
      method: "POST",
      url: "/api/tokens",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { name: "CLI Token" },
    });
    assert.equal(tokRes.statusCode, 201);
    const apiTok = (tokRes.json() as { token: string }).token;

    const bearerProj = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { authorization: `Bearer ${apiTok}` },
      payload: { name: "CLI Created App" },
    });
    assert.equal(bearerProj.statusCode, 201);

    // 5c. WEBAUTHN & MFA NEGATIVE TESTS
    const oldWebauthn = await app.inject({
      method: "POST",
      url: "/api/auth/webauthn/register",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { credentialId: "fake", publicKey: "fake", deviceName: "fake" },
    });
    assert.equal(oldWebauthn.statusCode, 404);

    const optRes = await app.inject({
      method: "POST",
      url: "/api/auth/webauthn/register/options",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
    });
    assert.equal(optRes.statusCode, 200);
    const { challengeId } = optRes.json() as { challengeId: string; options: { challenge: string } };

    const forgedAttestation = await app.inject({
      method: "POST",
      url: "/api/auth/webauthn/register/verify",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: {
        challengeId,
        deviceName: "YubiKey",
        response: { id: "forged", rawId: "forged", type: "public-key", response: {} },
      },
    });
    assert.equal(forgedAttestation.statusCode, 400);

    // Reusing the same challengeId must be rejected (one-time consumption)
    const replayChallenge = await app.inject({
      method: "POST",
      url: "/api/auth/webauthn/register/verify",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: {
        challengeId,
        deviceName: "YubiKey",
        response: { id: "forged", rawId: "forged", type: "public-key", response: {} },
      },
    });
    assert.equal(replayChallenge.statusCode, 400);

    // Invalid TOTP verification must be rejected
    await app.inject({
      method: "POST",
      url: "/api/auth/mfa/setup",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
    });
    const badTotp = await app.inject({
      method: "POST",
      url: "/api/auth/mfa/verify",
      headers: { cookie: cookieA, "x-csrf-token": bodyA.csrfToken },
      payload: { code: "000000" },
    });
    assert.equal(badTotp.statusCode, 400);
    void bodyB;

    // 6. GITHUB WEBHOOK signature & replay protection
    const payload = { ref: "refs/heads/main" };
    const sig =
      "sha256=" +
      crypto
        .createHmac("sha256", "test_webhook_secret_xyz")
        .update(JSON.stringify(payload))
        .digest("hex");

    const badWebhook = await app.inject({
      method: "POST",
      url: "/api/webhooks/github",
      headers: {
        "x-github-delivery": "deliv-1",
        "x-github-event": "push",
        "x-hub-signature-256": "sha256=invalid",
      },
      payload,
    });
    assert.equal(badWebhook.statusCode, 401);

    const goodWebhook = await app.inject({
      method: "POST",
      url: "/api/webhooks/github",
      headers: {
        "x-github-delivery": "deliv-1",
        "x-github-event": "push",
        "x-hub-signature-256": sig,
      },
      payload,
    });
    assert.equal(goodWebhook.statusCode, 202);

    const replayWebhook = await app.inject({
      method: "POST",
      url: "/api/webhooks/github",
      headers: {
        "x-github-delivery": "deliv-1",
        "x-github-event": "push",
        "x-hub-signature-256": sig,
      },
      payload,
    });
    assert.equal(replayWebhook.statusCode, 200);
    assert.equal((replayWebhook.json() as { deduplicated: boolean }).deduplicated, true);
  } finally {
    await app.close();
    await closeDatabase();
  }
});
