import type { FastifyReply, FastifyRequest } from "fastify";
import { hasPermission, randomToken, redactObject, type Permission } from "@vibeshield/shared-types";
import type { VibeShieldDb } from "../db/index.js";
import { auditEvents } from "../db/schema.js";
import { resolveAuthContext, SESSION_COOKIE_NAME, type AuthContext } from "./auth.js";

declare module "fastify" {
  interface FastifyRequest {
    auth?: AuthContext;
  }
}

export function createAuthPreHandler(db: VibeShieldDb) {
  return async function requireAuth(request: FastifyRequest, reply: FastifyReply) {
    const cookieToken = request.cookies?.[SESSION_COOKIE_NAME];
    const authHeader =
      typeof request.headers.authorization === "string"
        ? request.headers.authorization
        : undefined;
    const requestedOrgId =
      typeof request.headers["x-vibeshield-org-id"] === "string"
        ? request.headers["x-vibeshield-org-id"]
        : undefined;

    const ctx = await resolveAuthContext(db, cookieToken, authHeader, requestedOrgId);
    if (!ctx) {
      return reply.code(401).send({ error: "Unauthorized" });
    }
    request.auth = ctx;
  };
}

export function requirePermission(permission: Permission) {
  return async function checkPerm(request: FastifyRequest, reply: FastifyReply) {
    if (!request.auth) {
      return reply.code(401).send({ error: "Unauthorized" });
    }
    if (!hasPermission(request.auth.role, permission)) {
      return reply.code(403).send({
        error: "Forbidden",
        requiredPermission: permission,
      });
    }
    if (
      request.auth.authType === "api_token" &&
      !request.auth.tokenScopes?.includes(permission)
    ) {
      return reply.code(403).send({
        error: "Forbidden: API token lacks required scope",
        requiredPermission: permission,
      });
    }
  };
}

export async function recordAuditEvent(
  db: VibeShieldDb,
  params: {
    organizationId: string;
    actorUserId?: string;
    action: string;
    resourceType: string;
    resourceId?: string;
    metadata?: Record<string, unknown>;
    ipAddress?: string;
  }
): Promise<void> {
  const safeMeta = params.metadata ? redactObject(params.metadata) : {};
  await db.insert(auditEvents).values({
    id: `aud_${randomToken(12)}`,
    organizationId: params.organizationId,
    actorUserId: params.actorUserId ?? null,
    action: params.action,
    resourceType: params.resourceType,
    resourceId: params.resourceId ?? null,
    metadataJson: JSON.stringify(safeMeta),
    ipAddress: params.ipAddress ?? null,
  });
}
