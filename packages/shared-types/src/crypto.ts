import crypto from "node:crypto";

const AES_ALGO = "aes-256-gcm";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

export interface EncryptedEnvelope {
  version: 1;
  alg: "aes-256-gcm";
  iv: string;
  tag: string;
  ciphertext: string;
  keyId: string;
  aadBound?: boolean;
}

export type Keyring = Record<string, string>;

function deriveKey(masterKey: string): Buffer {
  if (/^[0-9a-fA-F]{64}$/.test(masterKey)) {
    return Buffer.from(masterKey, "hex");
  }
  return crypto.createHash("sha256").update(masterKey, "utf8").digest().subarray(0, KEY_BYTES);
}

function resolveKey(keyOrRing: string | Keyring, keyId: string): string {
  if (typeof keyOrRing === "string") return keyOrRing;
  const k = keyOrRing[keyId];
  if (!k) {
    throw new Error("Encryption key not found in keyring");
  }
  return k;
}

/**
 * Envelope encryption using AES-256-GCM with per-record random IV and optional AAD
 * binding ciphertext to its intended record and tenant.
 */
export function encryptEnvelope(
  plaintext: string,
  masterKey: string,
  keyId = "local-master-v1",
  aad?: string
): EncryptedEnvelope {
  if (!masterKey || masterKey.length < 16) {
    throw new Error("Encryption key does not meet minimum length requirement");
  }
  const key = deriveKey(masterKey);
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(AES_ALGO, key, iv, { authTagLength: TAG_BYTES });
  if (aad) {
    cipher.setAAD(Buffer.from(aad, "utf8"));
  }
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    version: 1,
    alg: AES_ALGO,
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    keyId,
    aadBound: Boolean(aad),
  };
}

export function decryptEnvelope(
  envelope: EncryptedEnvelope,
  keyOrRing: string | Keyring,
  aad?: string
): string {
  const rawKey = resolveKey(keyOrRing, envelope.keyId);
  const key = deriveKey(rawKey);
  const iv = Buffer.from(envelope.iv, "base64");
  const tag = Buffer.from(envelope.tag, "base64");
  const ciphertext = Buffer.from(envelope.ciphertext, "base64");

  if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error("Invalid envelope authentication metadata");
  }

  const decipher = crypto.createDecipheriv(AES_ALGO, key, iv, { authTagLength: TAG_BYTES });
  if (envelope.aadBound || aad) {
    if (!aad) {
      throw new Error("Associated authenticated data required for decryption");
    }
    decipher.setAAD(Buffer.from(aad, "utf8"));
  }
  decipher.setAuthTag(tag);

  try {
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return plaintext.toString("utf8");
  } catch {
    throw new Error("Envelope decryption authentication failed");
  }
}

export function rotateEnvelope(
  envelope: EncryptedEnvelope,
  keyring: Keyring,
  targetKeyId: string,
  aad?: string
): EncryptedEnvelope {
  const plaintext = decryptEnvelope(envelope, keyring, aad);
  const targetKey = resolveKey(keyring, targetKeyId);
  return encryptEnvelope(plaintext, targetKey, targetKeyId, aad);
}

export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "base64");
  if (bufA.length !== bufB.length) {
    const bUtf8 = Buffer.from(b, "utf8");
    if (bufA.length !== bUtf8.length) return false;
    return crypto.timingSafeEqual(bufA, bUtf8);
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function constantTimeEqualUtf8(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function sha256Hex(input: string): string {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("hex");
}
