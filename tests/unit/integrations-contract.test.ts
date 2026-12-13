import test from "node:test";
import assert from "node:assert/strict";
import { PROVIDER_ADAPTERS, type ProviderName } from "../../packages/integrations/dist/index.js";

test("All 7 cloud connectors fail closed with unverified when credentials are missing", async () => {
  const providers: ProviderName[] = [
    "supabase",
    "firebase",
    "vercel",
    "cloudflare",
    "render",
    "aws",
    "gcp",
  ];

  for (const p of providers) {
    const adapter = PROVIDER_ADAPTERS[p];
    assert.ok(adapter, `Missing adapter for ${p}`);
    assert.equal(adapter.implemented, true);
    assert.ok(adapter.requiredReadOnlyScopes.length > 0);

    const res = await adapter.audit({});
    assert.equal(res.provider, p);
    assert.equal(res.liveApiVerified, false);
    assert.ok(res.checks.length > 0);
    assert.equal(res.checks[0].verificationStatus, "unverified");
  }
});

test("Firebase adapter detects wildcard firestore rules and passes scoped auth rules", async () => {
  const bad = await PROVIDER_ADAPTERS.firebase.audit({
    firestoreRules: "allow read, write: if true;",
  });
  assert.equal(bad.checks[0].status, "fail");

  const good = await PROVIDER_ADAPTERS.firebase.audit({
    firestoreRules: "allow read, write: if request.auth != null;",
  });
  assert.equal(good.checks[0].status, "pass");
});
