import crypto from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import { constantTimeEqualUtf8, randomToken } from "@vibeshield/shared-types";
import { SESSION_COOKIE_NAME } from "./auth.js";

export const CSRF_COOKIE_NAME = "vibeshield_csrf";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const CSRF_EXEMPT_PATHS = new Set([
  "/api/auth/login",
  "/api/auth/register",
  "/api/auth/webauthn/login/options",
  "/api/auth/webauthn/login/verify",
  "/api/webhooks/github",
]);

export function generateCsrfToken(csrfSecret: string): string {
  const nonce = randomToken(16);
  const sig = crypto.createHmac("sha256", csrfSecret).update(nonce).digest("hex");
  return `${nonce}.${sig}`;
}

export function verifyCsrfTokenSignature(token: string, csrfSecret: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [nonce, sig] = parts;
  if (!nonce || !sig) return false;
  const expected = crypto.createHmac("sha256", csrfSecret).update(nonce).digest("hex");
  return constantTimeEqualUtf8(sig, expected);
}

export function setCsrfCookie(reply: FastifyReply, csrfSecret: string, isProd: boolean): string {
  const token = generateCsrfToken(csrfSecret);
  reply.setCookie(CSRF_COOKIE_NAME, token, {
    httpOnly: false, // Readable by dashboard JS to send in x-csrf-token header
    sameSite: "lax",
    secure: isProd,
    path: "/",
  });
  return token;
}

export function createCsrfPreHandler(options: {
  csrfSecret: string;
  allowedOrigins: string[];
}) {
  const allowedOriginSet = new Set(options.allowedOrigins.map((o) => o.replace(/\/$/, "")));

  return async function enforceCsrf(request: FastifyRequest, reply: FastifyReply) {
    if (SAFE_METHODS.has(request.method)) return;

    const urlPath = request.url.split("?")[0];
    if (CSRF_EXEMPT_PATHS.has(urlPath)) return;

    // Only skip CSRF for pure Bearer API token requests (when NO browser session cookie is present)
    const sessionCookie = request.cookies?.[SESSION_COOKIE_NAME];
    const authHeader = request.headers.authorization;
    if (!sessionCookie && authHeader?.startsWith("Bearer ")) return;

    // If no session cookie is present, auth middleware will handle 401
    if (!sessionCookie) return;

    // 1. Origin / Referer check (when present)
    const originHeader = request.headers.origin;
    const refererHeader = request.headers.referer;
    if (originHeader) {
      if (!allowedOriginSet.has(originHeader.replace(/\/$/, ""))) {
        return reply.code(403).send({ error: "CSRF_ORIGIN_MISMATCH" });
      }
    } else if (refererHeader) {
      try {
        const refOrigin = new URL(refererHeader).origin;
        if (!allowedOriginSet.has(refOrigin)) {
          return reply.code(403).send({ error: "CSRF_REFERER_MISMATCH" });
        }
      } catch {
        return reply.code(403).send({ error: "CSRF_INVALID_REFERER" });
      }
    }

    // 2. Signed Double-Submit Cookie check
    const cookieToken = request.cookies?.[CSRF_COOKIE_NAME];
    const headerToken =
      typeof request.headers["x-csrf-token"] === "string"
        ? request.headers["x-csrf-token"]
        : undefined;

    if (!cookieToken || !headerToken) {
      return reply.code(403).send({ error: "CSRF_TOKEN_MISSING" });
    }

    if (!constantTimeEqualUtf8(cookieToken, headerToken)) {
      return reply.code(403).send({ error: "CSRF_TOKEN_MISMATCH" });
    }

    if (!verifyCsrfTokenSignature(headerToken, options.csrfSecret)) {
      return reply.code(403).send({ error: "CSRF_TOKEN_INVALID" });
    }
  };
}
