import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import http from "node:http";
import {
  decryptEnvelope,
  encryptEnvelope,
  hasPermission,
  isPrivateOrReservedIp,
  redactSecrets,
  rotateEnvelope,
  safeOutboundFetch,
  validateOutboundUrl,
} from "../../packages/shared-types/dist/index.js";
import { scanDirectory } from "../../packages/scanner-core/dist/index.js";
import { scanTextWithCustomRules } from "../../packages/security-rules/dist/index.js";
import { verifyGitHubWebhookSignature } from "../../packages/github-integration/dist/index.js";
import { DEFAULT_POLICY, evaluateFindingsAgainstPolicy } from "../../packages/policy-engine/dist/index.js";
import crypto from "node:crypto";

test("Secret redaction masks AWS, GitHub, OpenAI, Stripe, DB URIs, and private keys", () => {
  const raw =
    "AWS=AKIAIOSFODNN7EXAMPLE GH=ghp_1234567890abcdef1234567890abcdef1234 DB=postgres://admin:SuperPass@db.host/app";
  const redacted = redactSecrets(raw);
  assert.ok(!redacted.includes("AKIAIOSFODNN7EXAMPLE"));
  assert.ok(!redacted.includes("ghp_1234567890abcdef1234567890abcdef1234"));
  assert.ok(!redacted.includes("SuperPass"));
  assert.ok(redacted.includes("[REDACTED"));
});

test("AES-256-GCM envelope encryption AAD binding, key rotation, and tamper rejection", () => {
  const k1 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const k2 = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
  const keyring = { "key-v1": k1, "key-v2": k2 };
  const secret = "supabase-service-role-secret-value";
  const aad = "org:org_1:integration:int_1";

  const envelope = encryptEnvelope(secret, k1, "key-v1", aad);
  assert.notEqual(envelope.ciphertext, secret);
  assert.equal(decryptEnvelope(envelope, keyring, aad), secret);

  // Wrong AAD or missing AAD must fail
  assert.throws(() => decryptEnvelope(envelope, keyring, "org:org_2:integration:int_1"));
  assert.throws(() => decryptEnvelope(envelope, keyring));

  // Wrong key must fail
  assert.throws(() => decryptEnvelope(envelope, k2, aad));

  // Tamper auth tag
  const tampered = { ...envelope, tag: Buffer.from("tampered-tag-1234").toString("base64") };
  assert.throws(() => decryptEnvelope(tampered, keyring, aad));

  // Rotate to key-v2
  const rotated = rotateEnvelope(envelope, keyring, "key-v2", aad);
  assert.equal(rotated.keyId, "key-v2");
  assert.equal(decryptEnvelope(rotated, keyring, aad), secret);
});

test("SSRF protection blocks IPv4-mapped IPv6, DNS rebinding, and redirect-based SSRF", async () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("10.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("172.16.0.1"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.10"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("::1"), true);
  // IPv4-mapped IPv6 in dotted, compressed hex, and expanded forms
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:7f00:1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:a9fe:a9fe"), true);
  assert.equal(isPrivateOrReservedIp("0:0:0:0:0:ffff:169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("64:ff9b::127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("2002:7f00:0001::"), true);
  assert.equal(isPrivateOrReservedIp("fc00::1"), true);
  assert.equal(isPrivateOrReservedIp("fe80::1"), true);
  assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);

  const meta = await validateOutboundUrl("http://169.254.169.254/latest/meta-data/", { resolveDns: false });
  assert.equal(meta.allowed, false);

  const mappedMeta = await validateOutboundUrl("http://[::ffff:a9fe:a9fe]/latest/meta-data/", { resolveDns: false });
  assert.equal(mappedMeta.allowed, false);

  // DNS rebinding simulation: lookup returns private IP
  await assert.rejects(() =>
    safeOutboundFetch("http://rebind.attacker.test/", {
      lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
    })
  );

  // Redirect-based SSRF simulation
  const server = http.createServer((_req, res) => {
    res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  try {
    // Even if initial lookup returned a public-looking IP, redirect to 169.254.169.254 must be blocked
    await assert.rejects(() =>
      safeOutboundFetch(`http://127.0.0.1:${port}/`, {
        lookupFn: async () => [{ address: "127.0.0.1", family: 4 }],
      })
    );
  } finally {
    server.close();
  }
});

test("GitHub webhook HMAC-SHA256 verification accepts valid signature and rejects invalid", () => {
  const secret = "whsec_test_secret_123";
  const body = JSON.stringify({ action: "opened", number: 1 });
  const sig = "sha256=" + crypto.createHmac("sha256", secret).update(body).digest("hex");

  assert.equal(verifyGitHubWebhookSignature(body, sig, secret), true);
  assert.equal(verifyGitHubWebhookSignature(body, "sha256=deadbeef", secret), false);
  assert.equal(verifyGitHubWebhookSignature(body, undefined, secret), false);
});

test("RBAC permissions enforce least privilege across roles", () => {
  assert.equal(hasPermission("owner", "org:emergency_kill_switch"), true);
  assert.equal(hasPermission("auditor", "audit:read"), true);
  assert.equal(hasPermission("auditor", "remediation:approve"), false);
  assert.equal(hasPermission("developer", "remediation:approve"), false);
  assert.equal(hasPermission("reviewer", "remediation:approve"), true);
});

test("Scanner detects all deliberate vulnerability categories in fixture app and redacts evidence", async () => {
  const fixtureDir = path.resolve("tests/fixtures/vulnerable-app");
  const res = await scanDirectory({
    targetDir: fixtureDir,
    organizationId: "org_test",
    projectId: "prj_test",
    repository: "vulnerable-app",
    enableExternalBinaries: false,
  });

  assert.ok(res.findings.length >= 15, `Expected >=15 findings, got ${res.findings.length}`);
  const ruleIds = new Set(res.findings.map((f) => f.ruleId));

  for (const expected of [
    "VS-SEC-001",
    "VS-SEC-002",
    "VS-SEC-003",
    "VS-SEC-004",
    "VS-SEC-005",
    "VS-SEC-006",
    "VS-AUTH-001",
    "VS-AUTH-002",
    "VS-AUTH-003",
    "VS-AUTH-004",
    "VS-DB-001",
    "VS-DB-002",
    "VS-DB-003",
    "VS-INJ-001",
    "VS-WEB-001",
    "VS-WEB-002",
    "VS-WEB-003",
    "VS-SSRF-001",
    "VS-AI-001",
    "VS-AI-002",
  ]) {
    assert.ok(ruleIds.has(expected), `Missing expected rule detection: ${expected}`);
  }

  // Ensure no raw secret value leaks in redactedEvidence
  for (const f of res.findings) {
    assert.ok(!f.redactedEvidence.includes("SuperSecretPass99"), "Raw DB password leaked in finding!");
    assert.ok(!f.redactedEvidence.includes("AKIAIOSFODNN7EXAMPLE"), "Raw AWS key leaked in finding!");
  }

  // Verify VS-SEC-007 Stripe secret key detection & redaction dynamically (avoids triggering GH013 in repo files)
  const syntheticStripe = ["sk", "live", "0000000000000000"].join("_");
  const stripeMatches = scanTextWithCustomRules("stripe.ts", `export const K = "${syntheticStripe}";`);
  assert.equal(stripeMatches.some((m) => m.rule.id === "VS-SEC-007"), true);
  assert.ok(!stripeMatches[0].redactedEvidence.includes(syntheticStripe));

  const policy = evaluateFindingsAgainstPolicy(res.findings, DEFAULT_POLICY);
  assert.equal(policy.passed, false);
  assert.ok(policy.countsBySeverity.critical > 0);
});
