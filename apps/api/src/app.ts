import Fastify, { type FastifyInstance } from "fastify";
import cookie from "@fastify/cookie";
import cors from "@fastify/cors";
import helmet from "@fastify/helmet";
import rateLimit from "@fastify/rate-limit";
import { sql } from "drizzle-orm";
import { initDatabase, type VibeShieldDb } from "./db/index.js";
import { scans } from "./db/schema.js";
import { getConfig } from "./lib/config.js";
import { createCsrfPreHandler } from "./lib/csrf.js";
import { registerAuthRoutes } from "./routes/auth.js";
import { registerProjectRoutes } from "./routes/projects.js";
import { registerRemediationRoutes } from "./routes/remediations.js";
import { registerIntegrationRoutes } from "./routes/integrations.js";

export async function buildApp(options?: {
  db?: VibeShieldDb;
  pgliteDataDir?: string;
}): Promise<{ app: FastifyInstance; db: VibeShieldDb }> {
  const cfg = getConfig();
  const db =
    options?.db ??
    (
      await initDatabase({
        driver: options?.pgliteDataDir ? "pglite" : undefined,
        pgliteDataDir: options?.pgliteDataDir,
      })
    ).db;

  const app = Fastify({
    logger: process.env.NODE_ENV !== "test",
    bodyLimit: 2 * 1024 * 1024, // 2MB strict body limit
  });

  // Preserve exact raw bytes for GitHub webhook HMAC-SHA256 verification
  app.addContentTypeParser("application/json", { parseAs: "buffer" }, (req, body, done) => {
    (req as unknown as { rawBody?: Buffer }).rawBody = body as Buffer;
    try {
      const str = (body as Buffer).toString("utf8");
      done(null, str ? JSON.parse(str) : {});
    } catch (err) {
      done(err as Error, undefined);
    }
  });

  await app.register(helmet, {
    contentSecurityPolicy: false,
  });

  await app.register(cors, {
    origin: [cfg.dashboardUrl, "http://localhost:3000"],
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  });

  await app.register(cookie, {
    secret: cfg.sessionSecret,
  });

  await app.register(rateLimit, {
    max: 120,
    timeWindow: "1 minute",
  });

  app.addHook(
    "preHandler",
    createCsrfPreHandler({
      csrfSecret: cfg.csrfSecret,
      allowedOrigins: [cfg.dashboardUrl, "http://localhost:3000"],
    })
  );

  app.get("/health", async () => ({
    status: "ok",
    service: "vibeshield-api",
    timestamp: new Date().toISOString(),
  }));

  app.get("/ready", async (_request, reply) => {
    try {
      await db.execute(sql`SELECT 1`);
      return { ready: true, database: "connected" };
    } catch {
      return reply.code(503).send({ ready: false, database: "unavailable" });
    }
  });

  app.get("/metrics", async () => {
    const allScans = await db.select({ status: scans.status }).from(scans);
    const counts = { queued: 0, running: 0, completed: 0, failed: 0, cancelled: 0 };
    for (const s of allScans) {
      if (s.status in counts) counts[s.status as keyof typeof counts]++;
    }
    return {
      uptimeSeconds: Math.floor(process.uptime()),
      scans: counts,
    };
  });

  await registerAuthRoutes(app, db);
  await registerProjectRoutes(app, db);
  await registerRemediationRoutes(app, db);
  await registerIntegrationRoutes(app, db);

  return { app, db };
}
