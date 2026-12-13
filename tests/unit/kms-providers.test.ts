import test from "node:test";
import assert from "node:assert/strict";
import {
  AwsKmsProvider,
  createKmsProvider,
  DevLocalKmsProvider,
  GcpKmsProvider,
  VaultTransitKmsProvider,
} from "../../packages/shared-types/dist/index.js";

test("DevLocalKmsProvider refuses to initialize in production without explicit override", () => {
  const prevEnv = process.env.NODE_ENV;
  const prevAllow = process.env.ALLOW_DEV_LOCAL_KMS;
  try {
    process.env.NODE_ENV = "production";
    delete process.env.ALLOW_DEV_LOCAL_KMS;
    assert.throws(() => new DevLocalKmsProvider({ k1: "0123456789abcdef0123456789abcdef" }, "k1"));
  } finally {
    process.env.NODE_ENV = prevEnv;
    if (prevAllow !== undefined) process.env.ALLOW_DEV_LOCAL_KMS = prevAllow;
  }
});

test("DevLocalKmsProvider supports AAD binding, tamper rejection, and key rotation", async () => {
  const k0 = "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff";
  const k1 = "ffffeeeeddddccccbbbbaaaa9999888877776666555544443333222211110000";
  const providerV0 = new DevLocalKmsProvider({ "local-master-v0": k0 }, "local-master-v0");
  const providerV1 = new DevLocalKmsProvider(
    { "local-master-v0": k0, "local-master-v1": k1 },
    "local-master-v1"
  );

  const aad = "org:org_1:integration:int_1";
  const env0 = await providerV0.wrapSecret("my-provider-token", aad);
  assert.equal(env0.keyId, "local-master-v0");

  // Wrong AAD fails
  await assert.rejects(() => providerV1.unwrapSecret(env0, "org:org_2:integration:int_1"));

  // Rotate v0 -> v1
  const env1 = await providerV1.rotateSecret(env0, aad);
  assert.equal(env1.keyId, "local-master-v1");
  assert.equal(await providerV1.unwrapSecret(env1, aad), "my-provider-token");
});

test("Cloud KMS providers (AWS, GCP, Vault) fail closed when unconfigured or on provider error", async () => {
  assert.throws(() => new AwsKmsProvider({ keyId: "", region: "" }), /KMS_NOT_CONFIGURED/);
  assert.throws(() => new VaultTransitKmsProvider({ addr: "", token: "", keyName: "" }), /KMS_NOT_CONFIGURED/);
  assert.throws(
    () => new GcpKmsProvider({ keyResourceName: "", accessTokenProvider: async () => "" }),
    /KMS_NOT_CONFIGURED/
  );
  assert.throws(() => createKmsProvider({ provider: "aws-kms", masterKey: "x".repeat(32) }), /KMS_NOT_CONFIGURED/);

  // Vault provider failure handling against unreachable local port
  const vault = new VaultTransitKmsProvider({
    addr: "http://127.0.0.1:1",
    token: "hvs.fake",
    keyName: "vibeshield",
  });
  await assert.rejects(() => vault.wrapSecret("secret", "aad"));
});
