import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { FastifyInstance } from "fastify";
import { eq, and, desc } from "drizzle-orm";
import { z } from "zod";
import { randomToken, RemediationStatusSchema } from "@vibeshield/shared-types";
import { scanDirectory } from "@vibeshield/scanner-core";
import { DEFAULT_POLICY, evaluateFindingsAgainstPolicy } from "@vibeshield/policy-engine";
import type { VibeShieldDb } from "../db/index.js";
import { withTenantTx } from "../db/index.js";
import { findings, notifications, policies, projects, scans } from "../db/schema.js";
import { createAuthPreHandler, recordAuditEvent, requirePermission } from "../lib/tenancy.js";
import { getConfig } from "../lib/config.js";
import { ScanJobCoordinator } from "../lib/queue.js";
import { BullMqScanDriver } from "../lib/bullmq-queue.js";

const CreateProjectSchema = z.object({
  name: z.string().min(2).max(100),
  repoFullName: z.string().max(200).optional(),
  defaultBranch: z.string().max(100).default("main"),
  framework: z.string().max(80).optional(),
  aiToolOrigin: z.string().max(80).optional(),
  verifiedDomain: z.string().max(200).optional(),
});

const TriggerScanSchema = z.object({
  localPath: z.string().optional(),
  files: z
    .array(
      z.object({
        path: z.string().min(1).max(300),
        content: z.string().max(512_000),
      })
    )
    .max(100)
    .optional(),
  branch: z.string().default("main"),
  commitSha: z.string().optional(),
  triggerType: z.enum(["manual", "cli", "webhook_push", "webhook_pr", "scheduled"]).default("manual"),
});

export async function registerProjectRoutes(app: FastifyInstance, db: VibeShieldDb) {
  const cfg = getConfig();
  const requireAuth = createAuthPreHandler(db);
  const jobCoordinator = new ScanJobCoordinator(cfg.sessionSecret);
  const bullMqDriver =
    process.env.QUEUE_DRIVER === "bullmq" && process.env.REDIS_URL
      ? new BullMqScanDriver(process.env.REDIS_URL, cfg.sessionSecret)
      : null;

  app.get(
    "/api/projects",
    { preHandler: [requireAuth, requirePermission("project:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(projects)
          .where(eq(projects.organizationId, auth.organizationId))
          .orderBy(desc(projects.createdAt))
      );
    }
  );

  app.post(
    "/api/projects",
    { preHandler: [requireAuth, requirePermission("project:create")] },
    async (request, reply) => {
      const auth = request.auth!;
      const parsed = CreateProjectSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: "Invalid project payload", details: parsed.error.flatten() });
      }

      const id = `prj_${randomToken(12)}`;
      const slug =
        parsed.data.name
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, "-")
          .replace(/^-|-$/g, "")
          .slice(0, 40) +
        "-" +
        randomToken(2);

      const domainToken = parsed.data.verifiedDomain ? `vibeshield-verify=${randomToken(16)}` : null;

      const created = await withTenantTx(db, auth.organizationId, async (tx) => {
        await tx.insert(projects).values({
          id,
          organizationId: auth.organizationId,
          name: parsed.data.name.trim(),
          slug,
          repoFullName: parsed.data.repoFullName ?? null,
          defaultBranch: parsed.data.defaultBranch,
          framework: parsed.data.framework ?? null,
          aiToolOrigin: parsed.data.aiToolOrigin ?? null,
          verifiedDomain: parsed.data.verifiedDomain ?? null,
          domainVerificationToken: domainToken,
        });

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "project.created",
          resourceType: "project",
          resourceId: id,
          ipAddress: request.ip,
        });

        const [row] = await tx.select().from(projects).where(eq(projects.id, id)).limit(1);
        return row;
      });
      return reply.code(201).send(created);
    }
  );

  app.get(
    "/api/projects/:projectId",
    { preHandler: [requireAuth, requirePermission("project:read")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { projectId } = request.params as { projectId: string };
      const project = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [row] = await tx
          .select()
          .from(projects)
          .where(and(eq(projects.id, projectId), eq(projects.organizationId, auth.organizationId)))
          .limit(1);
        return row;
      });
      if (!project) return reply.code(404).send({ error: "Project not found" });
      return project;
    }
  );

  app.delete(
    "/api/projects/:projectId",
    { preHandler: [requireAuth, requirePermission("project:delete")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { projectId } = request.params as { projectId: string };
      const deleted = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [project] = await tx
          .select()
          .from(projects)
          .where(and(eq(projects.id, projectId), eq(projects.organizationId, auth.organizationId)))
          .limit(1);
        if (!project) return false;

        await tx
          .delete(projects)
          .where(and(eq(projects.id, projectId), eq(projects.organizationId, auth.organizationId)));

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "project.deleted",
          resourceType: "project",
          resourceId: projectId,
          ipAddress: request.ip,
        });
        return true;
      });
      if (!deleted) return reply.code(404).send({ error: "Project not found" });

      return { ok: true };
    }
  );

  // Trigger a real scan using @vibeshield/scanner-core
  app.post(
    "/api/projects/:projectId/scan",
    { preHandler: [requireAuth, requirePermission("scan:trigger")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { projectId } = request.params as { projectId: string };
      const parsed = TriggerScanSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        return reply.code(400).send({ error: "Invalid scan payload", details: parsed.error.flatten() });
      }

      const [project] = await withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(projects)
          .where(and(eq(projects.id, projectId), eq(projects.organizationId, auth.organizationId)))
          .limit(1)
      );
      if (!project) return reply.code(404).send({ error: "Project not found" });

      const scanId = `scn_${randomToken(12)}`;
      const startedAt = new Date();
      const idempotencyKey =
        (typeof request.headers["idempotency-key"] === "string" && request.headers["idempotency-key"]) ||
        scanId;

      await withTenantTx(db, auth.organizationId, async (tx) => {
        await tx.insert(scans).values({
          id: scanId,
          organizationId: auth.organizationId,
          projectId,
          triggerType: parsed.data.triggerType,
          commitSha: parsed.data.commitSha ?? null,
          branch: parsed.data.branch,
          status: "queued",
          startedAt,
        });
      });

      const enqueued = await jobCoordinator.enqueueDurableJob(db, {
        organizationId: auth.organizationId,
        projectId,
        scanId,
        idempotencyKey,
      });
      if (!enqueued.enqueued || !enqueued.job) {
        return reply.code(429).send({
          error: enqueued.reason ?? "Could not enqueue scan job",
          existingJobId: enqueued.existingJobId,
        });
      }

      if (bullMqDriver) {
        await bullMqDriver.enqueue({
          signedJob: enqueued.job,
          targetDir: parsed.data.localPath,
          triggerType: parsed.data.triggerType,
        });
      }

      await jobCoordinator.claimJob(db, auth.organizationId, enqueued.job.jobId, "local-api-worker");

      let tempDir: string | null = null;
      let targetDir = "";

      try {
        if (parsed.data.files && parsed.data.files.length > 0) {
          let totalBytes = 0;
          tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "vibeshield-scan-"));
          const realTempDir = fs.realpathSync(tempDir);
          for (const f of parsed.data.files) {
            if (f.path.includes("\0") || path.isAbsolute(f.path) || f.path.includes("..")) {
              return reply.code(400).send({ error: "Invalid file path in upload" });
            }
            totalBytes += Buffer.byteLength(f.content, "utf8");
            if (totalBytes > 1024 * 1024) {
              return reply.code(413).send({ error: "Total uploaded file size exceeds 1MB limit" });
            }
            const dest = path.resolve(realTempDir, f.path);
            if (!dest.startsWith(realTempDir + path.sep)) {
              return reply.code(400).send({ error: "Path traversal rejected" });
            }
            fs.mkdirSync(path.dirname(dest), { recursive: true });
            fs.writeFileSync(dest, f.content, "utf8");
          }
          targetDir = realTempDir;
        } else if (parsed.data.localPath) {
          if (process.env.NODE_ENV === "production" || process.env.ENABLE_LOCAL_PATH_SCAN !== "true") {
            return reply.code(403).send({
              error: "localPath scanning is disabled by default; set ENABLE_LOCAL_PATH_SCAN=true in non-production or submit files[].",
            });
          }
          const resolvedLocal = fs.realpathSync(path.resolve(parsed.data.localPath));
          const allowedRoot = process.env.ALLOWED_LOCAL_SCAN_ROOT
            ? fs.realpathSync(path.resolve(process.env.ALLOWED_LOCAL_SCAN_ROOT))
            : null;
          if (allowedRoot && !resolvedLocal.startsWith(allowedRoot)) {
            return reply.code(403).send({
              error: "localPath escapes ALLOWED_LOCAL_SCAN_ROOT",
            });
          }
          targetDir = resolvedLocal;
        } else {
          return reply.code(400).send({
            error: "Provide either files[] or an authorized localPath to scan.",
          });
        }

        const result = await scanDirectory({
          targetDir,
          organizationId: auth.organizationId,
          projectId,
          repository: project.repoFullName ?? project.name,
          commitSha: parsed.data.commitSha,
          scanId,
        });

        // Deduplicate and preserve finding history inside tenant-scoped transaction
        const summary = await withTenantTx(db, auth.organizationId, async (tx) => {
          for (const f of result.findings) {
            const [existing] = await tx
              .select()
              .from(findings)
              .where(and(eq(findings.projectId, projectId), eq(findings.fingerprint, f.fingerprint)))
              .limit(1);

            if (existing) {
              await tx
                .update(findings)
                .set({
                  scanId,
                  lastSeenAt: new Date(),
                  commitSha: f.commitSha ?? existing.commitSha,
                  redactedEvidence: f.redactedEvidence,
                })
                .where(eq(findings.id, existing.id));
            } else {
              await tx.insert(findings).values({
                id: f.id,
                organizationId: auth.organizationId,
                projectId,
                scanId,
                repository: f.repository,
                commitSha: f.commitSha ?? null,
                scanner: f.scanner,
                scannerVersion: f.scannerVersion,
                ruleId: f.ruleId,
                category: f.category,
                severity: f.severity,
                confidence: f.confidence,
                verificationStatus: f.verificationStatus,
                title: f.title,
                filePath: f.filePath ?? null,
                startLine: f.startLine ?? null,
                endLine: f.endLine ?? null,
                redactedEvidence: f.redactedEvidence,
                explanation: f.explanation,
                potentialImpact: f.potentialImpact,
                recommendedRemediation: f.recommendedRemediation,
                verificationMethod: f.verificationMethod,
                remediationStatus: f.remediationStatus,
                fingerprint: f.fingerprint,
              });
            }
          }

          const [orgPolicy] = await tx
            .select()
            .from(policies)
            .where(eq(policies.organizationId, auth.organizationId))
            .limit(1);

          const policyEval = evaluateFindingsAgainstPolicy(
            result.findings,
            orgPolicy
              ? {
                  blockCriticalOnPr: orgPolicy.blockCriticalOnPr,
                  blockHighOnPr: orgPolicy.blockHighOnPr,
                  requireMfaForAdmins: orgPolicy.requireMfaForAdmins,
                  requireHumanApprovalForAutofix: orgPolicy.requireHumanApprovalForAutofix,
                  allowedAiProviders: JSON.parse(orgPolicy.allowedAiProvidersJson) as string[],
                }
              : DEFAULT_POLICY
          );

          const computedSummary = {
            filesScanned: result.filesScanned,
            detectedTechnologies: result.detectedTechnologies,
            findingsCount: result.findings.length,
            countsBySeverity: policyEval.countsBySeverity,
            policyPassed: policyEval.passed,
            blockedReasons: policyEval.blockedReasons,
            durationMs: result.durationMs,
          };

          await tx
            .update(scans)
            .set({
              status: "completed",
              scannersUsedJson: JSON.stringify(result.scanners),
              summaryJson: JSON.stringify(computedSummary),
              completedAt: new Date(),
            })
            .where(eq(scans.id, scanId));

          if (policyEval.countsBySeverity.critical > 0) {
            await tx.insert(notifications).values({
              id: `ntf_${randomToken(12)}`,
              organizationId: auth.organizationId,
              projectId,
              severity: "critical",
              title: `Critical findings detected in ${project.name}`,
              message: `${policyEval.countsBySeverity.critical} critical issue(s) found during ${parsed.data.triggerType} scan.`,
            });
          }

          await recordAuditEvent(tx, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: "scan.completed",
            resourceType: "scan",
            resourceId: scanId,
            metadata: { projectId, findingsCount: result.findings.length },
            ipAddress: request.ip,
          });

          return computedSummary;
        });

        await jobCoordinator.completeJob(db, auth.organizationId, enqueued.job.jobId);

        return {
          scanId,
          jobId: enqueued.job.jobId,
          status: "completed",
          summary,
          scanners: result.scanners,
          findings: result.findings,
        };
      } catch (err: unknown) {
        await jobCoordinator.failJob(
          db,
          auth.organizationId,
          enqueued.job.jobId,
          err instanceof Error ? err.message : "Scan failed"
        );
        await withTenantTx(db, auth.organizationId, async (tx) => {
          await tx
            .update(scans)
            .set({
              status: "failed",
              completedAt: new Date(),
              summaryJson: JSON.stringify({ error: err instanceof Error ? err.message : "Scan failed" }),
            })
            .where(eq(scans.id, scanId));
        });
        return reply.code(500).send({
          error: "Scan failed",
          scanId,
          details: err instanceof Error ? err.message : "Unknown error",
        });
      } finally {
        if (tempDir) {
          fs.rmSync(tempDir, { recursive: true, force: true });
        }
      }
    }
  );

  // Security Passport
  app.get(
    "/api/projects/:projectId/passport",
    { preHandler: [requireAuth, requirePermission("project:read")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { projectId } = request.params as { projectId: string };
      const data = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [project] = await tx
          .select()
          .from(projects)
          .where(and(eq(projects.id, projectId), eq(projects.organizationId, auth.organizationId)))
          .limit(1);
        if (!project) return null;

        const projectScans = await tx
          .select()
          .from(scans)
          .where(and(eq(scans.projectId, projectId), eq(scans.organizationId, auth.organizationId)))
          .orderBy(desc(scans.createdAt))
          .limit(5);

        const projectFindings = await tx
          .select()
          .from(findings)
          .where(and(eq(findings.projectId, projectId), eq(findings.organizationId, auth.organizationId)));

        return { project, projectScans, projectFindings };
      });
      if (!data) return reply.code(404).send({ error: "Project not found" });
      const { project, projectScans, projectFindings } = data;

      const latestScan = projectScans[0];
      const latestSummary = latestScan ? JSON.parse(latestScan.summaryJson) : {};
      const scannersUsed = latestScan ? JSON.parse(latestScan.scannersUsedJson) : [];

      return {
        passportVersion: "1.0",
        disclaimer:
          "Evidence-based security posture report. Not a guarantee or certification of invulnerability.",
        generatedAt: new Date().toISOString(),
        application: {
          id: project.id,
          name: project.name,
          repository: project.repoFullName,
          framework: project.framework,
          aiToolOrigin: project.aiToolOrigin,
          verifiedDomain: project.verifiedDomain,
        },
        scanScope: {
          latestScanId: latestScan?.id ?? null,
          latestScanTimestamp: latestScan?.completedAt ?? null,
          detectedTechnologies: latestSummary.detectedTechnologies ?? [],
          scanners: scannersUsed,
        },
        outstandingFindings: projectFindings.filter((f) => f.remediationStatus !== "verified_fixed"),
        resolvedFindingsCount: projectFindings.filter((f) => f.remediationStatus === "verified_fixed").length,
        unverifiedAreas: [
          "Live runtime penetration testing requires explicit domain verification.",
          "External cloud providers not connected remain unverified.",
        ],
      };
    }
  );

  app.post(
    "/api/scans/:scanId/cancel",
    { preHandler: [requireAuth, requirePermission("scan:trigger")] },
    async (request) => {
      const auth = request.auth!;
      const { scanId } = request.params as { scanId: string };
      await jobCoordinator.cancelScan(db, auth.organizationId, scanId);
      return { ok: true, scanId, status: "cancelled" };
    }
  );

  app.get(
    "/api/scans",
    { preHandler: [requireAuth, requirePermission("scan:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(scans)
          .where(eq(scans.organizationId, auth.organizationId))
          .orderBy(desc(scans.createdAt))
          .limit(50)
      );
    }
  );

  app.get(
    "/api/findings",
    { preHandler: [requireAuth, requirePermission("finding:read")] },
    async (request) => {
      const auth = request.auth!;
      const query = request.query as { projectId?: string; severity?: string };
      const all = await withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(findings)
          .where(eq(findings.organizationId, auth.organizationId))
          .orderBy(desc(findings.detectedAt))
      );

      return all.filter((f) => {
        if (query.projectId && f.projectId !== query.projectId) return false;
        if (query.severity && f.severity !== query.severity) return false;
        return true;
      });
    }
  );

  app.patch(
    "/api/findings/:findingId",
    { preHandler: [requireAuth, requirePermission("finding:triage")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { findingId } = request.params as { findingId: string };
      const body = z.object({ remediationStatus: RemediationStatusSchema }).safeParse(request.body);
      if (!body.success) return reply.code(400).send({ error: "Invalid remediationStatus" });

      const updated = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [existing] = await tx
          .select()
          .from(findings)
          .where(and(eq(findings.id, findingId), eq(findings.organizationId, auth.organizationId)))
          .limit(1);
        if (!existing) return false;

        await tx
          .update(findings)
          .set({ remediationStatus: body.data.remediationStatus })
          .where(and(eq(findings.id, findingId), eq(findings.organizationId, auth.organizationId)));

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "finding.triaged",
          resourceType: "finding",
          resourceId: findingId,
          metadata: { status: body.data.remediationStatus },
          ipAddress: request.ip,
        });
        return true;
      });
      if (!updated) return reply.code(404).send({ error: "Finding not found" });

      return { ok: true, remediationStatus: body.data.remediationStatus };
    }
  );
}
