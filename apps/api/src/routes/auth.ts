import type { FastifyInstance } from "fastify";
import { eq, and, isNull } from "drizzle-orm";
import { z } from "zod";
import { authenticator } from "otplib";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import {
  decryptEnvelope,
  encryptEnvelope,
  OrgRoleSchema,
  randomToken,
  sha256Hex,
  type EncryptedEnvelope,
} from "@vibeshield/shared-types";
import type { VibeShieldDb } from "../db/index.js";
import { withTenantTx } from "../db/index.js";
import {
  apiTokens,
  memberships,
  organizations,
  policies,
  sessions,
  users,
  webauthnChallenges,
  webauthnCredentials,
} from "../db/schema.js";
import {
  createSession,
  hashPassword,
  revokeSessionByToken,
  SESSION_COOKIE_NAME,
  verifyPassword,
} from "../lib/auth.js";
import { getConfig } from "../lib/config.js";
import { CSRF_COOKIE_NAME, setCsrfCookie } from "../lib/csrf.js";
import { createAuthPreHandler, recordAuditEvent, requirePermission } from "../lib/tenancy.js";

const RegisterSchema = z.object({
  email: z.string().email().max(200),
  password: z.string().min(10).max(128),
  displayName: z.string().min(2).max(100),
  organizationName: z.string().min(2).max(100).optional(),
});

const LoginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  totpCode: z.string().optional(),
});

function slugify(input: string): string {
  return (
    input
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 40) || "org"
  );
}

export async function registerAuthRoutes(app: FastifyInstance, db: VibeShieldDb) {
  const cfg = getConfig();
  const requireAuth = createAuthPreHandler(db);

  app.post("/api/auth/register", async (request, reply) => {
    const parsed = RegisterSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: "Invalid input", details: parsed.error.flatten() });
    }

    const email = parsed.data.email.toLowerCase().trim();
    const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
    if (existing.length > 0) {
      return reply.code(409).send({ error: "Email already registered" });
    }

    const userId = `usr_${randomToken(12)}`;
    const orgId = `org_${randomToken(12)}`;
    const orgName = parsed.data.organizationName?.trim() || `${parsed.data.displayName}'s Workspace`;
    const orgSlug = `${slugify(orgName)}-${randomToken(3)}`;

    await db.insert(users).values({
      id: userId,
      email,
      passwordHash: hashPassword(parsed.data.password),
      displayName: parsed.data.displayName.trim(),
    });

    await db.insert(organizations).values({
      id: orgId,
      name: orgName,
      slug: orgSlug,
      plan: "free",
    });

    await db.insert(memberships).values({
      id: `mem_${randomToken(12)}`,
      organizationId: orgId,
      userId,
      role: "owner",
    });

    await withTenantTx(db, orgId, async (tx) => {
      await tx.insert(policies).values({
        id: `pol_${randomToken(12)}`,
        organizationId: orgId,
      });

      await recordAuditEvent(tx, {
        organizationId: orgId,
        actorUserId: userId,
        action: "auth.register",
        resourceType: "user",
        resourceId: userId,
        ipAddress: request.ip,
      });
    });

    const ses = await createSession(db, {
      userId,
      activeOrgId: orgId,
      mfaVerified: false,
      ipAddress: request.ip,
      userAgent: request.headers["user-agent"],
    });

    reply.setCookie(SESSION_COOKIE_NAME, ses.rawToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: cfg.isProd,
      path: "/",
      expires: ses.expiresAt,
    });
    const csrfToken = setCsrfCookie(reply, cfg.csrfSecret, cfg.isProd);

    return reply.code(201).send({
      user: { id: userId, email, displayName: parsed.data.displayName, mfaEnabled: false },
      organization: { id: orgId, name: orgName, slug: orgSlug, role: "owner" },
      csrfToken,
    });
  });

  app.post("/api/auth/login", async (request, reply) => {
    const parsed = LoginSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: "Invalid credentials format" });
    }

    const email = parsed.data.email.toLowerCase().trim();
    const [user] = await db.select().from(users).where(eq(users.email, email)).limit(1);

    if (!user || !verifyPassword(parsed.data.password, user.passwordHash)) {
      return reply.code(401).send({ error: "Invalid email or password" });
    }

    let mfaVerified = false;
    if (user.mfaEnabled && user.mfaSecretEncrypted) {
      if (!parsed.data.totpCode) {
        return reply.code(403).send({ error: "MFA_REQUIRED", mfaRequired: true });
      }
      const envelope = JSON.parse(user.mfaSecretEncrypted) as EncryptedEnvelope;
      const secret = decryptEnvelope(envelope, cfg.encryptionMasterKey, `user:${user.id}:mfa`);
      const validTotp = authenticator.check(parsed.data.totpCode, secret);
      const currentStep = Math.floor(Date.now() / 30_000);
      if (!validTotp || (user.lastTotpStep !== null && currentStep <= user.lastTotpStep)) {
        return reply.code(401).send({ error: "Invalid or replayed MFA code" });
      }
      await db.update(users).set({ lastTotpStep: currentStep }).where(eq(users.id, user.id));
      mfaVerified = true;
    }

    const userMemberships = await db
      .select()
      .from(memberships)
      .where(eq(memberships.userId, user.id));
    const activeOrgId = userMemberships[0]?.organizationId ?? null;

    const ses = await createSession(db, {
      userId: user.id,
      activeOrgId,
      mfaVerified,
      ipAddress: request.ip,
      userAgent: request.headers["user-agent"],
    });

    if (activeOrgId) {
      await recordAuditEvent(db, {
        organizationId: activeOrgId,
        actorUserId: user.id,
        action: "auth.login",
        resourceType: "session",
        resourceId: ses.sessionId,
        ipAddress: request.ip,
      });
    }

    reply.setCookie(SESSION_COOKIE_NAME, ses.rawToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: cfg.isProd,
      path: "/",
      expires: ses.expiresAt,
    });
    const csrfToken = setCsrfCookie(reply, cfg.csrfSecret, cfg.isProd);

    return reply.send({
      user: {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        mfaEnabled: user.mfaEnabled,
      },
      activeOrgId,
      csrfToken,
    });
  });

  app.get("/api/auth/csrf", async (_request, reply) => {
    const csrfToken = setCsrfCookie(reply, cfg.csrfSecret, cfg.isProd);
    return { csrfToken };
  });

  app.post("/api/auth/logout", async (request, reply) => {
    const token = request.cookies?.[SESSION_COOKIE_NAME];
    if (token) {
      await revokeSessionByToken(db, token);
    }
    reply.clearCookie(SESSION_COOKIE_NAME, { path: "/" });
    reply.clearCookie(CSRF_COOKIE_NAME, { path: "/" });
    return { ok: true };
  });

  app.get("/api/auth/sessions", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const rows = await db
      .select({
        id: sessions.id,
        ipAddress: sessions.ipAddress,
        userAgent: sessions.userAgent,
        mfaVerified: sessions.mfaVerified,
        expiresAt: sessions.expiresAt,
        createdAt: sessions.createdAt,
      })
      .from(sessions)
      .where(and(eq(sessions.userId, auth.userId), isNull(sessions.revokedAt)));
    return rows.map((r) => ({ ...r, current: r.id === auth.sessionId }));
  });

  app.delete("/api/auth/sessions/:sessionId", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const { sessionId } = request.params as { sessionId: string };
    const [target] = await db
      .select()
      .from(sessions)
      .where(and(eq(sessions.id, sessionId), eq(sessions.userId, auth.userId)))
      .limit(1);
    if (!target) return reply.code(404).send({ error: "Session not found" });

    await db.update(sessions).set({ revokedAt: new Date() }).where(eq(sessions.id, sessionId));
    await withTenantTx(db, auth.organizationId, (tx) =>
      recordAuditEvent(tx, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "auth.session.revoked",
        resourceType: "session",
        resourceId: sessionId,
        ipAddress: request.ip,
      })
    );
    return { ok: true };
  });

  app.post("/api/auth/sessions/revoke-all", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const active = await db
      .select()
      .from(sessions)
      .where(and(eq(sessions.userId, auth.userId), isNull(sessions.revokedAt)));
    for (const s of active) {
      if (s.id !== auth.sessionId) {
        await db.update(sessions).set({ revokedAt: new Date() }).where(eq(sessions.id, s.id));
      }
    }
    return { ok: true, revokedCount: active.filter((s) => s.id !== auth.sessionId).length };
  });

  app.get("/api/auth/me", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const userMems = await db
      .select({
        organizationId: memberships.organizationId,
        role: memberships.role,
        name: organizations.name,
        slug: organizations.slug,
        plan: organizations.plan,
        emergencyKillSwitch: organizations.emergencyKillSwitch,
      })
      .from(memberships)
      .innerJoin(organizations, eq(memberships.organizationId, organizations.id))
      .where(eq(memberships.userId, auth.userId));

    const [user] = await db.select().from(users).where(eq(users.id, auth.userId)).limit(1);

    return {
      user: {
        id: auth.userId,
        email: auth.email,
        displayName: auth.displayName,
        mfaEnabled: user?.mfaEnabled ?? false,
        webauthnEnabled: user?.webauthnEnabled ?? false,
      },
      activeOrganizationId: auth.organizationId,
      role: auth.role,
      mfaVerified: auth.mfaVerified,
      organizations: userMems,
    };
  });

  app.post("/api/auth/mfa/setup", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const secret = authenticator.generateSecret();
    const otpauthUrl = authenticator.keyuri(auth.email, "VibeShield", secret);
    const encrypted = encryptEnvelope(
      secret,
      cfg.encryptionMasterKey,
      "local-master-v1",
      `user:${auth.userId}:mfa`
    );

    await db
      .update(users)
      .set({ mfaSecretEncrypted: JSON.stringify(encrypted), updatedAt: new Date() })
      .where(eq(users.id, auth.userId));

    return { otpauthUrl, manualSecret: secret };
  });

  app.post("/api/auth/mfa/verify", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const body = z.object({ code: z.string().min(6).max(8) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid code format" });

    const [user] = await db.select().from(users).where(eq(users.id, auth.userId)).limit(1);
    if (!user?.mfaSecretEncrypted) {
      return reply.code(400).send({ error: "MFA setup not initiated" });
    }
    const secret = decryptEnvelope(
      JSON.parse(user.mfaSecretEncrypted) as EncryptedEnvelope,
      cfg.encryptionMasterKey,
      `user:${auth.userId}:mfa`
    );
    const currentStep = Math.floor(Date.now() / 30_000);
    if (
      !authenticator.check(body.data.code, secret) ||
      (user.lastTotpStep !== null && currentStep <= user.lastTotpStep)
    ) {
      return reply.code(400).send({ error: "Invalid or replayed TOTP code" });
    }

    await db
      .update(users)
      .set({ mfaEnabled: true, lastTotpStep: currentStep, updatedAt: new Date() })
      .where(eq(users.id, auth.userId));
    if (auth.sessionId) {
      await db.update(sessions).set({ mfaVerified: true }).where(eq(sessions.id, auth.sessionId));
    }

    await withTenantTx(db, auth.organizationId, (tx) =>
      recordAuditEvent(tx, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "auth.mfa.enabled",
        resourceType: "user",
        resourceId: auth.userId,
        ipAddress: request.ip,
      })
    );

    return { mfaEnabled: true };
  });

  const expectedOrigin = cfg.dashboardUrl.replace(/\/$/, "");
  const expectedRPID = new URL(expectedOrigin).hostname;

  app.post("/api/auth/webauthn/register/options", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const existingCreds = await db
      .select()
      .from(webauthnCredentials)
      .where(eq(webauthnCredentials.userId, auth.userId));

    const options = await generateRegistrationOptions({
      rpName: "VibeShield",
      rpID: expectedRPID,
      userName: auth.email,
      userID: new TextEncoder().encode(auth.userId),
      attestationType: "none",
      excludeCredentials: existingCreds.map((c) => ({ id: c.credentialId })),
    });

    const challengeId = `wac_${randomToken(12)}`;
    await db.insert(webauthnChallenges).values({
      id: challengeId,
      userId: auth.userId,
      challenge: options.challenge,
      flowType: "registration",
      expiresAt: new Date(Date.now() + 5 * 60 * 1000),
    });

    return { challengeId, options };
  });

  app.post("/api/auth/webauthn/register/verify", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const body = z
      .object({
        challengeId: z.string().min(1),
        deviceName: z.string().min(1).max(80).default("Passkey"),
        response: z.record(z.string(), z.unknown()),
      })
      .safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid WebAuthn payload" });

    const [challengeRow] = await db
      .select()
      .from(webauthnChallenges)
      .where(eq(webauthnChallenges.id, body.data.challengeId))
      .limit(1);

    if (
      !challengeRow ||
      challengeRow.userId !== auth.userId ||
      challengeRow.flowType !== "registration" ||
      challengeRow.usedAt ||
      challengeRow.expiresAt.getTime() < Date.now()
    ) {
      return reply.code(400).send({ error: "Invalid or expired WebAuthn challenge" });
    }

    await db
      .update(webauthnChallenges)
      .set({ usedAt: new Date() })
      .where(eq(webauthnChallenges.id, challengeRow.id));

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: body.data.response as unknown as Parameters<typeof verifyRegistrationResponse>[0]["response"],
        expectedChallenge: challengeRow.challenge,
        expectedOrigin,
        expectedRPID,
      });
    } catch {
      return reply.code(400).send({ error: "WebAuthn attestation verification failed" });
    }

    if (!verification.verified || !verification.registrationInfo) {
      return reply.code(400).send({ error: "WebAuthn registration not verified" });
    }

    const { credential } = verification.registrationInfo;
    await db.insert(webauthnCredentials).values({
      id: `wak_${randomToken(12)}`,
      userId: auth.userId,
      credentialId: credential.id,
      publicKey: Buffer.from(credential.publicKey).toString("base64url"),
      counter: credential.counter,
      deviceName: body.data.deviceName,
    });

    await db.update(users).set({ webauthnEnabled: true }).where(eq(users.id, auth.userId));
    await withTenantTx(db, auth.organizationId, (tx) =>
      recordAuditEvent(tx, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "auth.webauthn.registered",
        resourceType: "webauthn_credential",
        ipAddress: request.ip,
      })
    );

    return { webauthnEnabled: true, credentialId: credential.id };
  });

  app.post("/api/auth/webauthn/login/options", async (request, reply) => {
    const body = z.object({ email: z.string().email() }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid email" });

    const [user] = await db
      .select()
      .from(users)
      .where(eq(users.email, body.data.email.toLowerCase().trim()))
      .limit(1);
    if (!user) return reply.code(404).send({ error: "User not found" });

    const creds = await db
      .select()
      .from(webauthnCredentials)
      .where(eq(webauthnCredentials.userId, user.id));
    if (creds.length === 0) {
      return reply.code(400).send({ error: "No passkeys registered for this account" });
    }

    const options = await generateAuthenticationOptions({
      rpID: expectedRPID,
      allowCredentials: creds.map((c) => ({ id: c.credentialId })),
    });

    const challengeId = `wac_${randomToken(12)}`;
    await db.insert(webauthnChallenges).values({
      id: challengeId,
      userId: user.id,
      challenge: options.challenge,
      flowType: "authentication",
      expiresAt: new Date(Date.now() + 5 * 60 * 1000),
    });

    return { challengeId, options };
  });

  app.post("/api/auth/webauthn/login/verify", async (request, reply) => {
    const body = z
      .object({
        challengeId: z.string().min(1),
        response: z.record(z.string(), z.unknown()),
      })
      .safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid WebAuthn payload" });

    const [challengeRow] = await db
      .select()
      .from(webauthnChallenges)
      .where(eq(webauthnChallenges.id, body.data.challengeId))
      .limit(1);

    if (
      !challengeRow ||
      !challengeRow.userId ||
      challengeRow.flowType !== "authentication" ||
      challengeRow.usedAt ||
      challengeRow.expiresAt.getTime() < Date.now()
    ) {
      return reply.code(400).send({ error: "Invalid or expired WebAuthn challenge" });
    }

    await db
      .update(webauthnChallenges)
      .set({ usedAt: new Date() })
      .where(eq(webauthnChallenges.id, challengeRow.id));

    const respId = typeof body.data.response.id === "string" ? body.data.response.id : "";
    const [cred] = await db
      .select()
      .from(webauthnCredentials)
      .where(
        and(
          eq(webauthnCredentials.userId, challengeRow.userId),
          eq(webauthnCredentials.credentialId, respId)
        )
      )
      .limit(1);

    if (!cred) return reply.code(401).send({ error: "Unknown passkey credential" });

    let verification;
    try {
      verification = await verifyAuthenticationResponse({
        response: body.data.response as unknown as Parameters<typeof verifyAuthenticationResponse>[0]["response"],
        expectedChallenge: challengeRow.challenge,
        expectedOrigin,
        expectedRPID,
        credential: {
          id: cred.credentialId,
          publicKey: Buffer.from(cred.publicKey, "base64url"),
          counter: cred.counter,
        },
      });
    } catch {
      return reply.code(401).send({ error: "WebAuthn assertion verification failed" });
    }

    if (!verification.verified) {
      return reply.code(401).send({ error: "WebAuthn authentication rejected" });
    }

    await db
      .update(webauthnCredentials)
      .set({ counter: verification.authenticationInfo.newCounter })
      .where(eq(webauthnCredentials.id, cred.id));

    const userMemberships = await db
      .select()
      .from(memberships)
      .where(eq(memberships.userId, challengeRow.userId));
    const activeOrgId = userMemberships[0]?.organizationId ?? null;

    const ses = await createSession(db, {
      userId: challengeRow.userId,
      activeOrgId,
      mfaVerified: true,
      ipAddress: request.ip,
      userAgent: request.headers["user-agent"],
    });

    reply.setCookie(SESSION_COOKIE_NAME, ses.rawToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: cfg.isProd,
      path: "/",
      expires: ses.expiresAt,
    });
    const csrfToken = setCsrfCookie(reply, cfg.csrfSecret, cfg.isProd);

    return { ok: true, activeOrgId, mfaVerified: true, csrfToken };
  });

  // Organization management
  app.post("/api/orgs", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const body = z.object({ name: z.string().min(2).max(100) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid organization name" });

    const orgId = `org_${randomToken(12)}`;
    const slug = `${slugify(body.data.name)}-${randomToken(3)}`;

    await db.insert(organizations).values({ id: orgId, name: body.data.name.trim(), slug });
    await db.insert(memberships).values({
      id: `mem_${randomToken(12)}`,
      organizationId: orgId,
      userId: auth.userId,
      role: "owner",
    });
    await db.insert(policies).values({ id: `pol_${randomToken(12)}`, organizationId: orgId });

    await recordAuditEvent(db, {
      organizationId: orgId,
      actorUserId: auth.userId,
      action: "org.created",
      resourceType: "organization",
      resourceId: orgId,
      ipAddress: request.ip,
    });

    return reply.code(201).send({ id: orgId, name: body.data.name.trim(), slug, role: "owner" });
  });

  app.post("/api/orgs/switch", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const body = z.object({ organizationId: z.string().min(1) }).safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid organizationId" });

    const [mem] = await db
      .select()
      .from(memberships)
      .where(
        and(
          eq(memberships.organizationId, body.data.organizationId),
          eq(memberships.userId, auth.userId)
        )
      )
      .limit(1);
    if (!mem) return reply.code(403).send({ error: "Not a member of this organization" });

    if (auth.sessionId) {
      await db
        .update(sessions)
        .set({ activeOrgId: body.data.organizationId })
        .where(eq(sessions.id, auth.sessionId));
    }
    return { activeOrganizationId: body.data.organizationId, role: mem.role };
  });

  app.get("/api/orgs/members", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    return db
      .select({
        id: memberships.id,
        userId: users.id,
        email: users.email,
        displayName: users.displayName,
        role: memberships.role,
        mfaEnabled: users.mfaEnabled,
        createdAt: memberships.createdAt,
      })
      .from(memberships)
      .innerJoin(users, eq(memberships.userId, users.id))
      .where(eq(memberships.organizationId, auth.organizationId));
  });

  app.post(
    "/api/orgs/members",
    { preHandler: [requireAuth, requirePermission("org:members:manage")] },
    async (request, reply) => {
      const auth = request.auth!;
      const body = z
        .object({ email: z.string().email(), role: OrgRoleSchema })
        .safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: "Invalid member payload" });

      const [targetUser] = await db
        .select()
        .from(users)
        .where(eq(users.email, body.data.email.toLowerCase()))
        .limit(1);
      if (!targetUser) return reply.code(404).send({ error: "User not found" });

      const [existing] = await db
        .select()
        .from(memberships)
        .where(
          and(
            eq(memberships.organizationId, auth.organizationId),
            eq(memberships.userId, targetUser.id)
          )
        )
        .limit(1);

      if (body.data.role === "owner" && auth.role !== "owner") {
        return reply.code(403).send({ error: "Only an organization owner can assign the owner role" });
      }

      if (existing?.role === "owner" && body.data.role !== "owner") {
        if (auth.role !== "owner") {
          return reply.code(403).send({ error: "Only an owner can modify another owner's role" });
        }
        const owners = await db
          .select()
          .from(memberships)
          .where(
            and(eq(memberships.organizationId, auth.organizationId), eq(memberships.role, "owner"))
          );
        if (owners.length <= 1) {
          return reply.code(409).send({ error: "Cannot demote the last organization owner" });
        }
      }

      if (existing) {
        await db
          .update(memberships)
          .set({ role: body.data.role })
          .where(eq(memberships.id, existing.id));
      } else {
        await db.insert(memberships).values({
          id: `mem_${randomToken(12)}`,
          organizationId: auth.organizationId,
          userId: targetUser.id,
          role: body.data.role,
        });
      }

      await withTenantTx(db, auth.organizationId, (tx) =>
        recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "org.member.updated",
          resourceType: "membership",
          resourceId: targetUser.id,
          metadata: { role: body.data.role },
          ipAddress: request.ip,
        })
      );

      return { ok: true, userId: targetUser.id, role: body.data.role };
    }
  );

  app.post(
    "/api/orgs/kill-switch",
    { preHandler: [requireAuth, requirePermission("org:emergency_kill_switch")] },
    async (request, reply) => {
      const auth = request.auth!;
      const body = z.object({ enabled: z.boolean() }).safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: "Invalid payload" });

      await db
        .update(organizations)
        .set({ emergencyKillSwitch: body.data.enabled, updatedAt: new Date() })
        .where(eq(organizations.id, auth.organizationId));

      await recordAuditEvent(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: body.data.enabled ? "org.kill_switch.activated" : "org.kill_switch.deactivated",
        resourceType: "organization",
        resourceId: auth.organizationId,
        ipAddress: request.ip,
      });

      return { emergencyKillSwitch: body.data.enabled };
    }
  );

  // Scoped API Tokens for CLI / MCP
  app.get("/api/tokens", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    return withTenantTx(db, auth.organizationId, (tx) =>
      tx
        .select({
          id: apiTokens.id,
          name: apiTokens.name,
          scopesJson: apiTokens.scopesJson,
          lastUsedAt: apiTokens.lastUsedAt,
          revokedAt: apiTokens.revokedAt,
          createdAt: apiTokens.createdAt,
        })
        .from(apiTokens)
        .where(eq(apiTokens.organizationId, auth.organizationId))
    );
  });

  app.post("/api/tokens", { preHandler: requireAuth }, async (request, reply) => {
    const auth = request.auth!;
    const body = z
      .object({
        name: z.string().min(2).max(80),
        scopes: z.array(z.string().min(1)).min(1).max(20).optional(),
      })
      .safeParse(request.body);
    if (!body.success) return reply.code(400).send({ error: "Invalid token payload" });

    const scopes = body.data.scopes ?? ["scan:read", "scan:trigger", "project:create", "project:read"];
    const rawToken = `vs_${randomToken(24)}`;
    const id = `tok_${randomToken(12)}`;

    await withTenantTx(db, auth.organizationId, async (tx) => {
      await tx.insert(apiTokens).values({
        id,
        organizationId: auth.organizationId,
        userId: auth.userId,
        name: body.data.name,
        tokenHash: sha256Hex(rawToken),
        scopesJson: JSON.stringify(scopes),
      });

      await recordAuditEvent(tx, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "api_token.created",
        resourceType: "api_token",
        resourceId: id,
        metadata: { scopes },
        ipAddress: request.ip,
      });
    });

    return reply.code(201).send({ id, name: body.data.name, scopes, token: rawToken });
  });

  app.delete("/api/tokens/:id", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const { id } = request.params as { id: string };
    await withTenantTx(db, auth.organizationId, async (tx) => {
      await tx
        .update(apiTokens)
        .set({ revokedAt: new Date() })
        .where(and(eq(apiTokens.id, id), eq(apiTokens.organizationId, auth.organizationId)));

      await recordAuditEvent(tx, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "api_token.revoked",
        resourceType: "api_token",
        resourceId: id,
        ipAddress: request.ip,
      });
    });
    return { ok: true };
  });
}
