import type { FastifyInstance } from "fastify";
import { eq, and, desc } from "drizzle-orm";
import { z } from "zod";
import {
  decryptEnvelope,
  encryptEnvelope,
  randomToken,
  safeOutboundFetch,
  validateOutboundUrl,
  type EncryptedEnvelope,
} from "@vibeshield/shared-types";
import { PROVIDER_ADAPTERS, type ProviderName } from "@vibeshield/integrations";
import { verifyGitHubWebhookSignature } from "@vibeshield/github-integration";
import type { VibeShieldDb } from "../db/index.js";
import { withTenantTx } from "../db/index.js";
import {
  auditEvents,
  githubInstallations,
  integrations,
  monitoringTargets,
  notifications,
  organizations,
  policies,
  projects,
  webhookDeliveries,
} from "../db/schema.js";
import { getConfig } from "../lib/config.js";
import { createAuthPreHandler, recordAuditEvent, requirePermission } from "../lib/tenancy.js";

const CreateIntegrationSchema = z.object({
  provider: z.enum(["supabase", "vercel", "cloudflare", "firebase", "aws", "gcp", "render"]),
  name: z.string().min(2).max(100),
  scopeMode: z.enum(["read_only", "read_write"]).default("read_only"),
  credentials: z.record(z.string(), z.string()),
});

const PolicyUpdateSchema = z.object({
  blockCriticalOnPr: z.boolean().optional(),
  blockHighOnPr: z.boolean().optional(),
  requireMfaForAdmins: z.boolean().optional(),
  requireHumanApprovalForAutofix: z.boolean().optional(),
  allowedAiProviders: z.array(z.string()).optional(),
});

export async function registerIntegrationRoutes(app: FastifyInstance, db: VibeShieldDb) {
  const cfg = getConfig();
  const requireAuth = createAuthPreHandler(db);

  // Cloud Integrations (never returns raw encryptedCredentialsJson)
  app.get(
    "/api/integrations",
    { preHandler: [requireAuth, requirePermission("integration:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select({
            id: integrations.id,
            provider: integrations.provider,
            name: integrations.name,
            scopeMode: integrations.scopeMode,
            status: integrations.status,
            lastCheckedAt: integrations.lastCheckedAt,
            lastResultJson: integrations.lastResultJson,
            createdAt: integrations.createdAt,
          })
          .from(integrations)
          .where(eq(integrations.organizationId, auth.organizationId))
      );
    }
  );

  app.post(
    "/api/integrations",
    { preHandler: [requireAuth, requirePermission("integration:manage")] },
    async (request, reply) => {
      const auth = request.auth!;
      const parsed = CreateIntegrationSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: "Invalid integration payload", details: parsed.error.flatten() });
      }

      const id = `int_${randomToken(12)}`;
      const envelope = encryptEnvelope(
        JSON.stringify(parsed.data.credentials),
        cfg.encryptionMasterKey,
        "local-master-v1",
        `org:${auth.organizationId}:integration:${id}`
      );

      await withTenantTx(db, auth.organizationId, async (tx) => {
        await tx.insert(integrations).values({
          id,
          organizationId: auth.organizationId,
          provider: parsed.data.provider,
          name: parsed.data.name,
          scopeMode: parsed.data.scopeMode,
          encryptedCredentialsJson: JSON.stringify(envelope),
          status: "connected",
        });

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "integration.connected",
          resourceType: "integration",
          resourceId: id,
          metadata: { provider: parsed.data.provider, scopeMode: parsed.data.scopeMode },
          ipAddress: request.ip,
        });
      });

      return reply.code(201).send({
        id,
        provider: parsed.data.provider,
        name: parsed.data.name,
        scopeMode: parsed.data.scopeMode,
        status: "connected",
      });
    }
  );

  app.post(
    "/api/integrations/:id/audit",
    { preHandler: [requireAuth, requirePermission("integration:read")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { id } = request.params as { id: string };

      const [org] = await db
        .select()
        .from(organizations)
        .where(eq(organizations.id, auth.organizationId))
        .limit(1);
      if (org?.emergencyKillSwitch) {
        return reply.code(423).send({ error: "Organization emergency kill switch is active." });
      }

      const [integ] = await db
        .select()
        .from(integrations)
        .where(and(eq(integrations.id, id), eq(integrations.organizationId, auth.organizationId)))
        .limit(1);
      if (!integ) return reply.code(404).send({ error: "Integration not found" });

      const adapter = PROVIDER_ADAPTERS[integ.provider as ProviderName];
      const creds = JSON.parse(
        decryptEnvelope(
          JSON.parse(integ.encryptedCredentialsJson) as EncryptedEnvelope,
          cfg.encryptionMasterKey,
          `org:${auth.organizationId}:integration:${id}`
        )
      ) as Record<string, string>;

      const result = await adapter.audit(creds);

      await db
        .update(integrations)
        .set({
          lastCheckedAt: new Date(),
          lastResultJson: JSON.stringify(result),
          updatedAt: new Date(),
        })
        .where(eq(integrations.id, id));

      await recordAuditEvent(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "integration.audited",
        resourceType: "integration",
        resourceId: id,
        metadata: { provider: integ.provider, liveApiVerified: result.liveApiVerified },
        ipAddress: request.ip,
      });

      return result;
    }
  );

  app.delete(
    "/api/integrations/:id",
    { preHandler: [requireAuth, requirePermission("integration:manage")] },
    async (request) => {
      const auth = request.auth!;
      const { id } = request.params as { id: string };
      await db
        .delete(integrations)
        .where(and(eq(integrations.id, id), eq(integrations.organizationId, auth.organizationId)));

      await recordAuditEvent(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "integration.disconnected",
        resourceType: "integration",
        resourceId: id,
        ipAddress: request.ip,
      });

      return { ok: true };
    }
  );

  // Policies
  app.get(
    "/api/policies",
    { preHandler: [requireAuth, requirePermission("policy:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, async (tx) => {
        const [pol] = await tx
          .select()
          .from(policies)
          .where(eq(policies.organizationId, auth.organizationId))
          .limit(1);
        return pol ?? null;
      });
    }
  );

  app.patch(
    "/api/policies",
    { preHandler: [requireAuth, requirePermission("policy:manage")] },
    async (request, reply) => {
      const auth = request.auth!;
      const parsed = PolicyUpdateSchema.safeParse(request.body);
      if (!parsed.success) return reply.code(400).send({ error: "Invalid policy payload" });

      const updateValues: Record<string, unknown> = { updatedAt: new Date() };
      if (parsed.data.blockCriticalOnPr !== undefined)
        updateValues.blockCriticalOnPr = parsed.data.blockCriticalOnPr;
      if (parsed.data.blockHighOnPr !== undefined)
        updateValues.blockHighOnPr = parsed.data.blockHighOnPr;
      if (parsed.data.requireMfaForAdmins !== undefined)
        updateValues.requireMfaForAdmins = parsed.data.requireMfaForAdmins;
      if (parsed.data.requireHumanApprovalForAutofix !== undefined)
        updateValues.requireHumanApprovalForAutofix = parsed.data.requireHumanApprovalForAutofix;
      if (parsed.data.allowedAiProviders !== undefined)
        updateValues.allowedAiProvidersJson = JSON.stringify(parsed.data.allowedAiProviders);

      await db
        .update(policies)
        .set(updateValues)
        .where(eq(policies.organizationId, auth.organizationId));

      await recordAuditEvent(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "policy.updated",
        resourceType: "policy",
        ipAddress: request.ip,
      });

      const [updated] = await db
        .select()
        .from(policies)
        .where(eq(policies.organizationId, auth.organizationId))
        .limit(1);
      return updated;
    }
  );

  // Runtime Monitoring (with SSRF protection)
  app.get(
    "/api/monitoring",
    { preHandler: [requireAuth, requirePermission("project:read")] },
    async (request) => {
      const auth = request.auth!;
      return db
        .select()
        .from(monitoringTargets)
        .where(eq(monitoringTargets.organizationId, auth.organizationId));
    }
  );

  app.post(
    "/api/monitoring",
    { preHandler: [requireAuth, requirePermission("project:create")] },
    async (request, reply) => {
      const auth = request.auth!;
      const body = z
        .object({
          projectId: z.string().min(1),
          url: z.string().url(),
          domainVerified: z.boolean().default(false),
        })
        .safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: "Invalid monitoring target" });

      const ssrf = await validateOutboundUrl(body.data.url);
      if (!ssrf.allowed) {
        return reply.code(400).send({ error: `SSRF protection blocked URL: ${ssrf.reason}` });
      }

      const [proj] = await db
        .select()
        .from(projects)
        .where(and(eq(projects.id, body.data.projectId), eq(projects.organizationId, auth.organizationId)))
        .limit(1);
      if (!proj) return reply.code(404).send({ error: "Project not found" });

      const id = `mon_${randomToken(12)}`;
      // Never trust client-asserted domainVerified; must be verified via server-side DNS TXT
      await withTenantTx(db, auth.organizationId, async (tx) => {
        await tx.insert(monitoringTargets).values({
          id,
          organizationId: auth.organizationId,
          projectId: body.data.projectId,
          url: body.data.url,
          domainVerified: false,
        });
      });

      return reply.code(201).send({ id, url: body.data.url, domainVerified: false });
    }
  );

  app.post(
    "/api/monitoring/:id/check",
    { preHandler: [requireAuth, requirePermission("scan:trigger")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { id } = request.params as { id: string };
      const [target] = await db
        .select()
        .from(monitoringTargets)
        .where(and(eq(monitoringTargets.id, id), eq(monitoringTargets.organizationId, auth.organizationId)))
        .limit(1);
      if (!target) return reply.code(404).send({ error: "Monitoring target not found" });

      const ssrf = await validateOutboundUrl(target.url);
      if (!ssrf.allowed) {
        return reply.code(400).send({ error: `SSRF protection blocked URL: ${ssrf.reason}` });
      }

      try {
        const res = await safeOutboundFetch(target.url, { method: "HEAD", timeoutMs: 8000 });
        const posture = {
          checkedAt: new Date().toISOString(),
          statusCode: res.status,
          https: res.finalUrl.startsWith("https://"),
          headers: {
            strictTransportSecurity: res.headers["strict-transport-security"] ? "present" : "missing",
            contentSecurityPolicy: res.headers["content-security-policy"] ? "present" : "missing",
            xContentTypeOptions: res.headers["x-content-type-options"] ?? "missing",
            xFrameOptions: res.headers["x-frame-options"] ?? "missing",
          },
        };

        await db
          .update(monitoringTargets)
          .set({ lastCheckedAt: new Date(), lastPostureJson: JSON.stringify(posture) })
          .where(eq(monitoringTargets.id, id));

        return posture;
      } catch (err: unknown) {
        return reply.code(502).send({
          error: "Monitoring probe failed",
          details: err instanceof Error ? err.message : "Network error",
        });
      }
    }
  );

  // Notifications & Audit Events
  app.get("/api/notifications", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    return withTenantTx(db, auth.organizationId, (tx) =>
      tx
        .select()
        .from(notifications)
        .where(eq(notifications.organizationId, auth.organizationId))
        .orderBy(desc(notifications.createdAt))
        .limit(50)
    );
  });

  app.post("/api/notifications/:id/read", { preHandler: requireAuth }, async (request) => {
    const auth = request.auth!;
    const { id } = request.params as { id: string };
    await withTenantTx(db, auth.organizationId, (tx) =>
      tx
        .update(notifications)
        .set({ readAt: new Date() })
        .where(and(eq(notifications.id, id), eq(notifications.organizationId, auth.organizationId)))
    );
    return { ok: true };
  });

  app.get(
    "/api/audit-events",
    { preHandler: [requireAuth, requirePermission("audit:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(auditEvents)
          .where(eq(auditEvents.organizationId, auth.organizationId))
          .orderBy(desc(auditEvents.createdAt))
          .limit(100)
      );
    }
  );

  // GitHub App Installations & Webhook Receiver
  app.get(
    "/api/github/installations",
    { preHandler: [requireAuth, requirePermission("integration:read")] },
    async (request) => {
      const auth = request.auth!;
      return db
        .select()
        .from(githubInstallations)
        .where(eq(githubInstallations.organizationId, auth.organizationId));
    }
  );

  app.post(
    "/api/github/installations",
    { preHandler: [requireAuth, requirePermission("integration:manage")] },
    async (request, reply) => {
      const auth = request.auth!;
      const body = z
        .object({
          installationId: z.string().min(1),
          accountLogin: z.string().min(1),
          remediationEnabled: z.boolean().default(false),
        })
        .safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: "Invalid installation payload" });

      const id = `ghi_${randomToken(12)}`;
      const permissions = body.data.remediationEnabled
        ? { contents: "write", metadata: "read", pull_requests: "write", checks: "write" }
        : { contents: "read", metadata: "read", pull_requests: "read", checks: "write" };

      await db.insert(githubInstallations).values({
        id,
        organizationId: auth.organizationId,
        installationId: body.data.installationId,
        accountLogin: body.data.accountLogin,
        permissionsJson: JSON.stringify(permissions),
      });

      await recordAuditEvent(db, {
        organizationId: auth.organizationId,
        actorUserId: auth.userId,
        action: "github.installation.linked",
        resourceType: "github_installation",
        resourceId: id,
        metadata: { accountLogin: body.data.accountLogin },
        ipAddress: request.ip,
      });

      return reply.code(201).send({ id, permissions });
    }
  );

  // Public GitHub Webhook endpoint with HMAC-SHA256 & replay protection
  app.post(
    "/api/webhooks/github",
    {
      config: { rawBody: true },
    },
    async (request, reply) => {
      const deliveryId = request.headers["x-github-delivery"] as string | undefined;
      const event = (request.headers["x-github-event"] as string | undefined) ?? "unknown";
      const signature = request.headers["x-hub-signature-256"] as string | undefined;

      if (!deliveryId) {
        return reply.code(400).send({ error: "Missing X-GitHub-Delivery header" });
      }

      // Replay check
      const existing = await db
        .select()
        .from(webhookDeliveries)
        .where(eq(webhookDeliveries.deliveryId, deliveryId))
        .limit(1);
      if (existing.length > 0) {
        return reply.code(200).send({ ok: true, deduplicated: true });
      }

      const rawBody =
        (request as unknown as { rawBody?: Buffer }).rawBody ?? JSON.stringify(request.body ?? {});
      const secret = cfg.githubWebhookSecret;
      if (!secret) {
        return reply.code(503).send({ error: "GITHUB_WEBHOOK_SECRET not configured" });
      }

      const valid = verifyGitHubWebhookSignature(rawBody, signature, secret);
      if (!valid) {
        return reply.code(401).send({ error: "Invalid webhook signature" });
      }

      await db.insert(webhookDeliveries).values({
        id: `whd_${randomToken(12)}`,
        deliveryId,
        event,
        signatureValid: true,
      });

      return reply.code(202).send({ ok: true, event, deliveryId });
    }
  );
}
