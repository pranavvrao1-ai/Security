import crypto from "node:crypto";
import { eq, and, isNull, gt } from "drizzle-orm";
import type { VibeShieldDb } from "../db/index.js";
import { sessions, users, memberships, apiTokens } from "../db/schema.js";
import { randomToken, sha256Hex, type OrgRole } from "@vibeshield/shared-types";

export const SESSION_COOKIE_NAME = "vibeshield_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return `scrypt:${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export async function createSession(
  db: VibeShieldDb,
  params: {
    userId: string;
    activeOrgId: string | null;
    mfaVerified: boolean;
    ipAddress?: string;
    userAgent?: string;
  }
): Promise<{ rawToken: string; sessionId: string; expiresAt: Date }> {
  const rawToken = randomToken(32);
  const tokenHash = sha256Hex(rawToken);
  const sessionId = `ses_${randomToken(12)}`;
  const expiresAt = new Date(Date.now() + SESSION_TTL_MS);

  await db.insert(sessions).values({
    id: sessionId,
    userId: params.userId,
    tokenHash,
    activeOrgId: params.activeOrgId,
    mfaVerified: params.mfaVerified,
    ipAddress: params.ipAddress ?? null,
    userAgent: params.userAgent ?? null,
    expiresAt,
  });

  return { rawToken, sessionId, expiresAt };
}

export async function revokeSessionByToken(db: VibeShieldDb, rawToken: string): Promise<void> {
  const tokenHash = sha256Hex(rawToken);
  await db
    .update(sessions)
    .set({ revokedAt: new Date() })
    .where(eq(sessions.tokenHash, tokenHash));
}

export interface AuthContext {
  userId: string;
  email: string;
  displayName: string;
  organizationId: string;
  role: OrgRole;
  sessionId?: string;
  mfaVerified: boolean;
  authType: "session" | "api_token";
  tokenScopes?: string[];
}

export async function resolveAuthContext(
  db: VibeShieldDb,
  rawSessionToken?: string,
  rawAuthHeader?: string,
  requestedOrgId?: string
): Promise<AuthContext | null> {
  // 1. If Authorization header is explicitly supplied, NEVER fall back to session cookie
  if (rawAuthHeader !== undefined) {
    const bearer = rawAuthHeader.startsWith("Bearer ") ? rawAuthHeader.slice(7).trim() : "";
    if (!bearer.startsWith("vs_")) return null;

    const tokenHash = sha256Hex(bearer);
    const [tok] = await db
      .select()
      .from(apiTokens)
      .where(and(eq(apiTokens.tokenHash, tokenHash), isNull(apiTokens.revokedAt)))
      .limit(1);

    if (!tok) return null;
    if (tok.expiresAt && tok.expiresAt.getTime() < Date.now()) return null;

    const [user] = await db.select().from(users).where(eq(users.id, tok.userId)).limit(1);
    if (!user) return null;

    const [mem] = await db
      .select()
      .from(memberships)
      .where(
        and(eq(memberships.organizationId, tok.organizationId), eq(memberships.userId, user.id))
      )
      .limit(1);
    if (!mem) return null;

    await db
      .update(apiTokens)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiTokens.id, tok.id));

    let parsedScopes: string[] = [];
    try {
      parsedScopes = JSON.parse(tok.scopesJson) as string[];
    } catch {
      parsedScopes = [];
    }

    return {
      userId: user.id,
      email: user.email,
      displayName: user.displayName,
      organizationId: tok.organizationId,
      role: mem.role as OrgRole,
      mfaVerified: true,
      authType: "api_token",
      tokenScopes: parsedScopes,
    };
  }

  // 2. HTTP-only Session Cookie
  if (!rawSessionToken) return null;
  const tokenHash = sha256Hex(rawSessionToken);
  const [ses] = await db
    .select()
    .from(sessions)
    .where(
      and(
        eq(sessions.tokenHash, tokenHash),
        isNull(sessions.revokedAt),
        gt(sessions.expiresAt, new Date())
      )
    )
    .limit(1);

  if (!ses) return null;

  const [user] = await db.select().from(users).where(eq(users.id, ses.userId)).limit(1);
  if (!user) return null;

  const targetOrgId = requestedOrgId || ses.activeOrgId;
  if (!targetOrgId) return null;

  // Verify membership strictly in DB — never trust client-supplied orgId without membership check
  const [mem] = await db
    .select()
    .from(memberships)
    .where(and(eq(memberships.organizationId, targetOrgId), eq(memberships.userId, user.id)))
    .limit(1);

  if (!mem) return null;

  return {
    userId: user.id,
    email: user.email,
    displayName: user.displayName,
    organizationId: targetOrgId,
    role: mem.role as OrgRole,
    sessionId: ses.id,
    mfaVerified: ses.mfaVerified,
    authType: "session",
  };
}
