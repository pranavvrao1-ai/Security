import crypto from "node:crypto";
import { KMSClient, GenerateDataKeyCommand, DecryptCommand } from "@aws-sdk/client-kms";
import {
  decryptEnvelope,
  encryptEnvelope,
  rotateEnvelope,
  type EncryptedEnvelope,
  type Keyring,
} from "./crypto.js";

export interface KeyManagementProvider {
  readonly providerName: "dev-local" | "aws-kms" | "gcp-kms" | "vault-transit";
  readonly isProductionSafe: boolean;
  wrapSecret(plaintext: string, aad?: string): Promise<EncryptedEnvelope>;
  unwrapSecret(envelope: EncryptedEnvelope, aad?: string): Promise<string>;
  rotateSecret(envelope: EncryptedEnvelope, aad?: string): Promise<EncryptedEnvelope>;
}

/**
 * Development-only local KMS provider using env-supplied keyring/master key.
 * Refuses to initialize in NODE_ENV=production unless ALLOW_DEV_LOCAL_KMS=true.
 */
export class DevLocalKmsProvider implements KeyManagementProvider {
  readonly providerName = "dev-local" as const;
  readonly isProductionSafe = false;
  private readonly keyring: Keyring;
  private readonly activeKeyId: string;

  constructor(keyring: Keyring, activeKeyId: string) {
    if (process.env.NODE_ENV === "production" && process.env.ALLOW_DEV_LOCAL_KMS !== "true") {
      throw new Error(
        "DevLocalKmsProvider is disabled in production. Configure a real KMS provider (AWS KMS, GCP KMS, or Vault)."
      );
    }
    this.keyring = keyring;
    this.activeKeyId = activeKeyId;
  }

  async wrapSecret(plaintext: string, aad?: string): Promise<EncryptedEnvelope> {
    const key = this.keyring[this.activeKeyId];
    if (!key) throw new Error("Active KMS key not found in local keyring");
    return encryptEnvelope(plaintext, key, this.activeKeyId, aad);
  }

  async unwrapSecret(envelope: EncryptedEnvelope, aad?: string): Promise<string> {
    return decryptEnvelope(envelope, this.keyring, aad);
  }

  async rotateSecret(envelope: EncryptedEnvelope, aad?: string): Promise<EncryptedEnvelope> {
    return rotateEnvelope(envelope, this.keyring, this.activeKeyId, aad);
  }
}

/**
 * Production AWS KMS Envelope Encryption Provider using @aws-sdk/client-kms.
 * Generates a per-record AES-256 data key via KMS GenerateDataKey with EncryptionContext (AAD),
 * encrypts plaintext locally with AES-256-GCM, and zeroizes the plaintext data key in memory.
 */
export class AwsKmsProvider implements KeyManagementProvider {
  readonly providerName = "aws-kms" as const;
  readonly isProductionSafe = true;
  private readonly client: KMSClient;
  private readonly keyId: string;

  constructor(options: { keyId: string; region: string }) {
    if (!options.keyId || !options.region) {
      throw new Error("KMS_NOT_CONFIGURED: AWS_KMS_KEY_ID and AWS_REGION are required.");
    }
    this.keyId = options.keyId;
    this.client = new KMSClient({ region: options.region });
  }

  async wrapSecret(plaintext: string, aad?: string): Promise<EncryptedEnvelope> {
    const res = await this.client.send(
      new GenerateDataKeyCommand({
        KeyId: this.keyId,
        KeySpec: "AES_256",
        EncryptionContext: aad ? { aad } : undefined,
      })
    );
    if (!res.Plaintext || !res.CiphertextBlob) {
      throw new Error("AWS KMS GenerateDataKey returned incomplete key material");
    }
    const dataKey = Buffer.from(res.Plaintext);
    const wrappedKeyB64 = Buffer.from(res.CiphertextBlob).toString("base64");
    try {
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv("aes-256-gcm", dataKey, iv, { authTagLength: 16 });
      if (aad) cipher.setAAD(Buffer.from(aad, "utf8"));
      const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
      const tag = cipher.getAuthTag();
      return {
        version: 1,
        alg: "aes-256-gcm",
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        ciphertext: JSON.stringify({ ct: ct.toString("base64"), edk: wrappedKeyB64 }),
        keyId: this.keyId,
        aadBound: Boolean(aad),
      };
    } finally {
      dataKey.fill(0);
    }
  }

  async unwrapSecret(envelope: EncryptedEnvelope, aad?: string): Promise<string> {
    const parsed = JSON.parse(envelope.ciphertext) as { ct: string; edk: string };
    const decRes = await this.client.send(
      new DecryptCommand({
        CiphertextBlob: Buffer.from(parsed.edk, "base64"),
        EncryptionContext: aad ? { aad } : undefined,
      })
    );
    if (!decRes.Plaintext) {
      throw new Error("AWS KMS Decrypt failed to return plaintext data key");
    }
    const dataKey = Buffer.from(decRes.Plaintext);
    try {
      const decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        dataKey,
        Buffer.from(envelope.iv, "base64"),
        { authTagLength: 16 }
      );
      if (envelope.aadBound || aad) {
        if (!aad) throw new Error("Associated authenticated data required");
        decipher.setAAD(Buffer.from(aad, "utf8"));
      }
      decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
      return Buffer.concat([
        decipher.update(Buffer.from(parsed.ct, "base64")),
        decipher.final(),
      ]).toString("utf8");
    } finally {
      dataKey.fill(0);
    }
  }

  async rotateSecret(envelope: EncryptedEnvelope, aad?: string): Promise<EncryptedEnvelope> {
    const plaintext = await this.unwrapSecret(envelope, aad);
    return this.wrapSecret(plaintext, aad);
  }
}

/**
 * Production HashiCorp Vault Transit KMS Provider.
 */
export class VaultTransitKmsProvider implements KeyManagementProvider {
  readonly providerName = "vault-transit" as const;
  readonly isProductionSafe = true;
  private readonly addr: string;
  private readonly token: string;
  private readonly keyName: string;

  constructor(options: { addr: string; token: string; keyName: string }) {
    if (!options.addr || !options.token || !options.keyName) {
      throw new Error("KMS_NOT_CONFIGURED: VAULT_ADDR, VAULT_TOKEN, and VAULT_TRANSIT_KEY are required.");
    }
    this.addr = options.addr.replace(/\/$/, "");
    this.token = options.token;
    this.keyName = options.keyName;
  }

  async wrapSecret(plaintext: string, aad?: string): Promise<EncryptedEnvelope> {
    const res = await fetch(`${this.addr}/v1/transit/encrypt/${encodeURIComponent(this.keyName)}`, {
      method: "POST",
      headers: { "X-Vault-Token": this.token, "Content-Type": "application/json" },
      body: JSON.stringify({
        plaintext: Buffer.from(plaintext, "utf8").toString("base64"),
        context: aad ? Buffer.from(aad, "utf8").toString("base64") : undefined,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`Vault Transit encrypt failed: HTTP ${res.status}`);
    const data = (await res.json()) as { data?: { ciphertext?: string } };
    if (!data.data?.ciphertext) throw new Error("Vault Transit returned no ciphertext");
    return {
      version: 1,
      alg: "aes-256-gcm",
      iv: "",
      tag: "",
      ciphertext: data.data.ciphertext,
      keyId: this.keyName,
      aadBound: Boolean(aad),
    };
  }

  async unwrapSecret(envelope: EncryptedEnvelope, aad?: string): Promise<string> {
    const res = await fetch(`${this.addr}/v1/transit/decrypt/${encodeURIComponent(this.keyName)}`, {
      method: "POST",
      headers: { "X-Vault-Token": this.token, "Content-Type": "application/json" },
      body: JSON.stringify({
        ciphertext: envelope.ciphertext,
        context: aad ? Buffer.from(aad, "utf8").toString("base64") : undefined,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`Vault Transit decrypt failed: HTTP ${res.status}`);
    const data = (await res.json()) as { data?: { plaintext?: string } };
    if (!data.data?.plaintext) throw new Error("Vault Transit returned no plaintext");
    return Buffer.from(data.data.plaintext, "base64").toString("utf8");
  }

  async rotateSecret(envelope: EncryptedEnvelope, aad?: string): Promise<EncryptedEnvelope> {
    const res = await fetch(`${this.addr}/v1/transit/rewrap/${encodeURIComponent(this.keyName)}`, {
      method: "POST",
      headers: { "X-Vault-Token": this.token, "Content-Type": "application/json" },
      body: JSON.stringify({
        ciphertext: envelope.ciphertext,
        context: aad ? Buffer.from(aad, "utf8").toString("base64") : undefined,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`Vault Transit rewrap failed: HTTP ${res.status}`);
    const data = (await res.json()) as { data?: { ciphertext?: string } };
    if (!data.data?.ciphertext) throw new Error("Vault Transit rewrap returned no ciphertext");
    return { ...envelope, ciphertext: data.data.ciphertext };
  }
}

/**
 * Production Google Cloud KMS Provider (REST API with OAuth2 Bearer token).
 */
export class GcpKmsProvider implements KeyManagementProvider {
  readonly providerName = "gcp-kms" as const;
  readonly isProductionSafe = true;
  private readonly keyResourceName: string;
  private readonly accessTokenProvider: () => Promise<string>;

  constructor(options: { keyResourceName: string; accessTokenProvider: () => Promise<string> }) {
    if (!options.keyResourceName) {
      throw new Error("KMS_NOT_CONFIGURED: GCP_KMS_KEY_NAME is required.");
    }
    this.keyResourceName = options.keyResourceName;
    this.accessTokenProvider = options.accessTokenProvider;
  }

  async wrapSecret(plaintext: string, aad?: string): Promise<EncryptedEnvelope> {
    const token = await this.accessTokenProvider();
    const res = await fetch(`https://cloudkms.googleapis.com/v1/${this.keyResourceName}:encrypt`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        plaintext: Buffer.from(plaintext, "utf8").toString("base64"),
        additionalAuthenticatedData: aad ? Buffer.from(aad, "utf8").toString("base64") : undefined,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`GCP KMS encrypt failed: HTTP ${res.status}`);
    const data = (await res.json()) as { ciphertext?: string };
    if (!data.ciphertext) throw new Error("GCP KMS returned no ciphertext");
    return {
      version: 1,
      alg: "aes-256-gcm",
      iv: "",
      tag: "",
      ciphertext: data.ciphertext,
      keyId: this.keyResourceName,
      aadBound: Boolean(aad),
    };
  }

  async unwrapSecret(envelope: EncryptedEnvelope, aad?: string): Promise<string> {
    const token = await this.accessTokenProvider();
    const res = await fetch(`https://cloudkms.googleapis.com/v1/${this.keyResourceName}:decrypt`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        ciphertext: envelope.ciphertext,
        additionalAuthenticatedData: aad ? Buffer.from(aad, "utf8").toString("base64") : undefined,
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) throw new Error(`GCP KMS decrypt failed: HTTP ${res.status}`);
    const data = (await res.json()) as { plaintext?: string };
    if (!data.plaintext) throw new Error("GCP KMS returned no plaintext");
    return Buffer.from(data.plaintext, "base64").toString("utf8");
  }

  async rotateSecret(envelope: EncryptedEnvelope, aad?: string): Promise<EncryptedEnvelope> {
    const plaintext = await this.unwrapSecret(envelope, aad);
    return this.wrapSecret(plaintext, aad);
  }
}

export function createKmsProvider(options: {
  provider?: string;
  masterKey: string;
  previousMasterKey?: string;
}): KeyManagementProvider {
  const provider = options.provider ?? process.env.KMS_PROVIDER ?? "dev-local";
  if (provider === "aws-kms") {
    return new AwsKmsProvider({
      keyId: process.env.AWS_KMS_KEY_ID ?? "",
      region: process.env.AWS_REGION ?? "",
    });
  }
  if (provider === "vault-transit") {
    return new VaultTransitKmsProvider({
      addr: process.env.VAULT_ADDR ?? "",
      token: process.env.VAULT_TOKEN ?? "",
      keyName: process.env.VAULT_TRANSIT_KEY ?? "",
    });
  }
  if (provider === "gcp-kms") {
    const staticToken = process.env.GCP_KMS_ACCESS_TOKEN ?? "";
    return new GcpKmsProvider({
      keyResourceName: process.env.GCP_KMS_KEY_NAME ?? "",
      accessTokenProvider: async () => {
        if (!staticToken) throw new Error("KMS_NOT_CONFIGURED: GCP_KMS_ACCESS_TOKEN not set");
        return staticToken;
      },
    });
  }

  const keyring: Keyring = { "local-master-v1": options.masterKey };
  if (options.previousMasterKey) {
    keyring["local-master-v0"] = options.previousMasterKey;
  }
  return new DevLocalKmsProvider(keyring, "local-master-v1");
}
