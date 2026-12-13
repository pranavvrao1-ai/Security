import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildApp } from "../../apps/api/dist/app.js";
import { closeDatabase } from "../../apps/api/dist/db/index.js";

test("Claude Audit Regressions: Auth fallback, Token Scopes, Mixed CSRF, localPath deny, Path Traversal, AutoFix Self-Approval & Hash Binding", async () => {
  process.env.NODE_ENV = "test";
  delete process.env.ENABLE_LOCAL_PATH_SCAN;

  const { app } = await buildApp({ pgliteDataDir: ":memory:" });

  try {
    // Register User 1 (Owner) & User 2 (Reviewer in same org)
    const reg1 = await app.inject({
      method: "POST",
      url: "/api/auth/register",
      payload: {
        email: "owner@audit.test",
        password: "StrongPassword123!",
        displayName: "Owner",
        organizationName: "Audit Org",
      },
    });
    assert.equal(reg1.statusCode, 201);
    const cookie1 = (reg1.headers["set-cookie"] as string[]).join("; ");
    const body1 = reg1.json() as { csrfToken: string; organization: { id: string } };

    const reg2 = await app.inject({
      method: "POST",
      url: "/api/auth/register",
      payload: {
        email: "reviewer@audit.test",
        password: "StrongPassword456!",
        displayName: "Reviewer",
        organizationName: "Reviewer Org",
      },
    });
    assert.equal(reg2.statusCode, 201);
    const cookie2 = (reg2.headers["set-cookie"] as string[]).join("; ");
    const body2 = reg2.json() as { csrfToken: string };

    // Add Reviewer to Audit Org
    const addMember = await app.inject({
      method: "POST",
      url: "/api/orgs/members",
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { email: "reviewer@audit.test", role: "reviewer" },
    });
    assert.equal(addMember.statusCode, 200);

    // Switch Reviewer's active org to Audit Org
    const switchOrg = await app.inject({
      method: "POST",
      url: "/api/orgs/switch",
      headers: { cookie: cookie2, "x-csrf-token": body2.csrfToken },
      payload: { organizationId: body1.organization.id },
    });
    assert.equal(switchOrg.statusCode, 200);

    // 1. AUTH FALLBACK EXPLOIT: Invalid Authorization header + valid cookie MUST return 401
    const authFallback = await app.inject({
      method: "GET",
      url: "/api/projects",
      headers: {
        cookie: cookie1,
        authorization: "Bearer invalid_token_do_not_fallback",
      },
    });
    assert.equal(authFallback.statusCode, 401);

    // 2. API TOKEN SCOPE ENFORCEMENT: Token with only ["scan:read"] cannot create projects
    const tokRes = await app.inject({
      method: "POST",
      url: "/api/tokens",
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { name: "Read Only Token", scopes: ["scan:read", "project:read"] },
    });
    assert.equal(tokRes.statusCode, 201);
    const readOnlyToken = (tokRes.json() as { token: string }).token;

    const scopedDenied = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { authorization: `Bearer ${readOnlyToken}` },
      payload: { name: "Should Fail" },
    });
    assert.equal(scopedDenied.statusCode, 403);

    // 3. MIXED COOKIE + BEARER CSRF BYPASS: Cookie present + Bearer present without CSRF -> 403
    const mixedCsrf = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: {
        cookie: cookie1,
        authorization: `Bearer ${readOnlyToken}`,
      },
      payload: { name: "Mixed CSRF Bypass" },
    });
    assert.equal(mixedCsrf.statusCode, 403);

    // Create a project legitimately
    const projRes = await app.inject({
      method: "POST",
      url: "/api/projects",
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { name: "Audit Target" },
    });
    assert.equal(projRes.statusCode, 201);
    const projId = (projRes.json() as { id: string }).id;

    // 4. DENY-BY-DEFAULT localPath: Rejected when ENABLE_LOCAL_PATH_SCAN is not "true"
    const localPathDenied = await app.inject({
      method: "POST",
      url: `/api/projects/${projId}/scan`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { localPath: path.resolve("tests/fixtures/vulnerable-app") },
    });
    assert.equal(localPathDenied.statusCode, 403);

    // 5. PATH TRAVERSAL in files[] upload: Rejected with 400
    const traversalScan = await app.inject({
      method: "POST",
      url: `/api/projects/${projId}/scan`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { files: [{ path: "../../etc/passwd", content: "root:x:0:0" }] },
    });
    assert.equal(traversalScan.statusCode, 400);

    // 6. CLEAN files[] SCAN + AUTOFIX SELF-APPROVAL & REPRODUCTION CHECK
    const vulnScan = await app.inject({
      method: "POST",
      url: `/api/projects/${projId}/scan`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: {
        files: [
          {
            path: "src/tls.ts",
            content: 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
          },
        ],
      },
    });
    assert.equal(vulnScan.statusCode, 200);
    const findingId = (vulnScan.json() as { findings: Array<{ id: string }> }).findings[0].id;

    const propRes = await app.inject({
      method: "POST",
      url: "/api/remediations/propose",
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { findingId },
    });
    assert.equal(propRes.statusCode, 201);
    const remId = (propRes.json() as { id: string }).id;

    // Rescan with originalContent that does NOT reproduce finding -> MUST fail
    const fakeOriginRescan = await app.inject({
      method: "POST",
      url: `/api/remediations/${remId}/verify-rescan`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: {
        filePath: "src/tls.ts",
        originalContent: "// clean code that never had the bug\n",
        patchedContent: "// still clean\n",
      },
    });
    assert.equal(fakeOriginRescan.statusCode, 200);
    assert.equal((fakeOriginRescan.json() as { passed: boolean }).passed, false);

    // Rescan with real originalContent -> passes
    const realRescan = await app.inject({
      method: "POST",
      url: `/api/remediations/${remId}/verify-rescan`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: {
        filePath: "src/tls.ts",
        originalContent: 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
        patchedContent: "// TLS verification enabled\n",
      },
    });
    assert.equal(realRescan.statusCode, 200);
    assert.equal((realRescan.json() as { passed: boolean }).passed, true);

    // Proposer (Owner) CANNOT approve their own remediation -> 403
    const selfApprove = await app.inject({
      method: "POST",
      url: `/api/remediations/${remId}/approve`,
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
    });
    assert.equal(selfApprove.statusCode, 403);

    // Independent Reviewer approves -> 200
    const reviewerApprove = await app.inject({
      method: "POST",
      url: `/api/remediations/${remId}/approve`,
      headers: { cookie: cookie2, "x-csrf-token": body2.csrfToken },
    });
    assert.equal(reviewerApprove.statusCode, 200);

    // 7. CLIENT-ASSERTED domainVerified MUST BE IGNORED (always false)
    const monRes = await app.inject({
      method: "POST",
      url: "/api/monitoring",
      headers: { cookie: cookie1, "x-csrf-token": body1.csrfToken },
      payload: { projectId: projId, url: "https://example.com", domainVerified: true },
    });
    assert.equal(monRes.statusCode, 201);
    assert.equal((monRes.json() as { domainVerified: boolean }).domainVerified, false);

    // 8. MCP symlink/path traversal check
    const { resolveSafePath } = await import("../../packages/mcp-server/dist/index.js");
    assert.throws(() => resolveSafePath("../../outside.txt"));
    void fs;
    void os;
  } finally {
    await app.close();
    await closeDatabase();
  }
});
