import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { FastifyInstance } from "fastify";
import { eq, and, desc } from "drizzle-orm";
import { z } from "zod";
import { randomToken, sha256Hex } from "@vibeshield/shared-types";
import { scanDirectory } from "@vibeshield/scanner-core";
import { exchangeInstallationToken, createRemediationPullRequest } from "@vibeshield/github-integration";
import type { VibeShieldDb } from "../db/index.js";
import { withTenantTx } from "../db/index.js";
import { findings, githubInstallations, projects, remediations } from "../db/schema.js";
import { getConfig } from "../lib/config.js";
import { createAuthPreHandler, recordAuditEvent, requirePermission } from "../lib/tenancy.js";

const ProposeSchema = z.object({
  findingId: z.string().min(1),
  proposedPatch: z.string().min(1).max(200_000).optional(),
  explanation: z.string().max(5000).optional(),
});

const VerifyRescanSchema = z.object({
  filePath: z.string().min(1).max(300),
  originalContent: z.string().max(500_000),
  patchedContent: z.string().max(500_000),
});

function buildDefaultPatchProposal(finding: typeof findings.$inferSelect): {
  patch: string;
  explanation: string;
} {
  return {
    patch: `// Remediation guidance for ${finding.ruleId} (${finding.filePath ?? "target"})\n// ${finding.recommendedRemediation}`,
    explanation: `${finding.explanation} Impact: ${finding.potentialImpact} Recommended fix: ${finding.recommendedRemediation}`,
  };
}

export async function registerRemediationRoutes(app: FastifyInstance, db: VibeShieldDb) {
  const requireAuth = createAuthPreHandler(db);

  app.get(
    "/api/remediations",
    { preHandler: [requireAuth, requirePermission("finding:read")] },
    async (request) => {
      const auth = request.auth!;
      return withTenantTx(db, auth.organizationId, (tx) =>
        tx
          .select()
          .from(remediations)
          .where(eq(remediations.organizationId, auth.organizationId))
          .orderBy(desc(remediations.createdAt))
      );
    }
  );

  app.post(
    "/api/remediations/propose",
    { preHandler: [requireAuth, requirePermission("remediation:propose")] },
    async (request, reply) => {
      const auth = request.auth!;
      const parsed = ProposeSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: "Invalid remediation proposal", details: parsed.error.flatten() });
      }

      const created = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [finding] = await tx
          .select()
          .from(findings)
          .where(
            and(
              eq(findings.id, parsed.data.findingId),
              eq(findings.organizationId, auth.organizationId)
            )
          )
          .limit(1);
        if (!finding) return null;

        const defaults = buildDefaultPatchProposal(finding);
        const id = `rem_${randomToken(12)}`;
        const branchName = `vibeshield/fix-${finding.ruleId.toLowerCase()}-${randomToken(3)}`;

        const proposedPatch = parsed.data.proposedPatch ?? defaults.patch;
        await tx.insert(remediations).values({
          id,
          organizationId: auth.organizationId,
          projectId: finding.projectId,
          findingId: finding.id,
          proposedPatch,
          explanation: parsed.data.explanation ?? defaults.explanation,
          branchName,
          status: "proposed",
          requiresHumanApproval: true,
          proposedBy: auth.userId,
        });

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "remediation.proposed",
          resourceType: "remediation",
          resourceId: id,
          metadata: { findingId: finding.id, ruleId: finding.ruleId },
          ipAddress: request.ip,
        });

        const [row] = await tx.select().from(remediations).where(eq(remediations.id, id)).limit(1);
        return row;
      });
      if (!created) return reply.code(404).send({ error: "Finding not found" });
      return reply.code(201).send(created);
    }
  );

  // Isolated disposable workspace verification & deterministic rescan
  app.post(
    "/api/remediations/:id/verify-rescan",
    { preHandler: [requireAuth, requirePermission("remediation:propose")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { id } = request.params as { id: string };
      const parsed = VerifyRescanSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ error: "Invalid verification payload", details: parsed.error.flatten() });
      }

      const lookup = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [remRow] = await tx
          .select()
          .from(remediations)
          .where(and(eq(remediations.id, id), eq(remediations.organizationId, auth.organizationId)))
          .limit(1);
        if (!remRow) return null;
        const [findingRow] = await tx
          .select()
          .from(findings)
          .where(eq(findings.id, remRow.findingId))
          .limit(1);
        return findingRow ? { rem: remRow, finding: findingRow } : null;
      });
      if (!lookup) return reply.code(404).send({ error: "Remediation or finding not found" });
      const { rem, finding } = lookup;

      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "vibeshield-autofix-"));
      try {
        const safeRel = path.normalize(parsed.data.filePath).replace(/^(\.\.(\/|\\|$))+/, "");
        const targetFile = path.resolve(tempDir, safeRel);
        if (!targetFile.startsWith(tempDir)) {
          return reply.code(400).send({ error: "Invalid file path" });
        }
        fs.mkdirSync(path.dirname(targetFile), { recursive: true });

        // 1. Pre-scan original content
        fs.writeFileSync(targetFile, parsed.data.originalContent, "utf8");
        const preScan = await scanDirectory({
          targetDir: tempDir,
          organizationId: auth.organizationId,
          projectId: rem.projectId,
          repository: "autofix-workspace",
          enableExternalBinaries: false,
        });

        // 2. Apply patch & post-scan
        fs.writeFileSync(targetFile, parsed.data.patchedContent, "utf8");
        const postScan = await scanDirectory({
          targetDir: tempDir,
          organizationId: auth.organizationId,
          projectId: rem.projectId,
          repository: "autofix-workspace",
          enableExternalBinaries: false,
        });

        const targetReproducedInPreScan = preScan.findings.some((f) => f.ruleId === finding.ruleId);
        const targetRuleStillPresent = postScan.findings.some((f) => f.ruleId === finding.ruleId);
        const newRegressions = postScan.findings.filter(
          (postF) => !preScan.findings.some((preF) => preF.ruleId === postF.ruleId)
        );

        const passed = targetReproducedInPreScan && !targetRuleStillPresent && newRegressions.length === 0;
        const newStatus = passed ? "rescan_passed" : "failed";
        const verifiedPatchHash = passed ? sha256Hex(parsed.data.patchedContent) : null;

        const preSummary = {
          count: preScan.findings.length,
          ruleIds: preScan.findings.map((f) => f.ruleId),
          targetReproducedInPreScan,
        };
        const postSummary = {
          count: postScan.findings.length,
          ruleIds: postScan.findings.map((f) => f.ruleId),
          targetRuleResolved: targetReproducedInPreScan && !targetRuleStillPresent,
          regressionsIntroduced: newRegressions.map((r) => r.ruleId),
        };

        await withTenantTx(db, auth.organizationId, async (tx) => {
          await tx
            .update(remediations)
            .set({
              status: newStatus,
              proposedPatch: parsed.data.patchedContent,
              verifiedPatchHash,
              preScanSummaryJson: JSON.stringify(preSummary),
              postScanSummaryJson: JSON.stringify(postSummary),
              updatedAt: new Date(),
            })
            .where(eq(remediations.id, id));

          await recordAuditEvent(tx, {
            organizationId: auth.organizationId,
            actorUserId: auth.userId,
            action: passed ? "remediation.rescan_passed" : "remediation.rescan_failed",
            resourceType: "remediation",
            resourceId: id,
            metadata: { preCount: preSummary.count, postCount: postSummary.count, passed },
            ipAddress: request.ip,
          });
        });

        return {
          remediationId: id,
          status: newStatus,
          passed,
          preScan: preSummary,
          postScan: postSummary,
        };
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    }
  );

  // Explicit human approval gate
  app.post(
    "/api/remediations/:id/approve",
    { preHandler: [requireAuth, requirePermission("remediation:approve")] },
    async (request, reply) => {
      const auth = request.auth!;
      const { id } = request.params as { id: string };
      const outcome = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [rem] = await tx
          .select()
          .from(remediations)
          .where(and(eq(remediations.id, id), eq(remediations.organizationId, auth.organizationId)))
          .limit(1);
        if (!rem) return { code: 404 as const };

        if (rem.proposedBy && rem.proposedBy === auth.userId) {
          return { code: 403 as const, error: "Proposer cannot approve their own remediation." };
        }

        if (rem.status !== "rescan_passed") {
          return { code: 409 as const, currentStatus: rem.status };
        }

        if (!rem.verifiedPatchHash || rem.verifiedPatchHash !== sha256Hex(rem.proposedPatch)) {
          return { code: 409 as const, currentStatus: "patch_hash_mismatch" };
        }

        await tx
          .update(remediations)
          .set({
            status: "approved",
            approvedBy: auth.userId,
            approvedAt: new Date(),
            updatedAt: new Date(),
          })
          .where(eq(remediations.id, id));

        await tx
          .update(findings)
          .set({ remediationStatus: "verified_fixed" })
          .where(and(eq(findings.id, rem.findingId), eq(findings.organizationId, auth.organizationId)));

        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "remediation.approved",
          resourceType: "remediation",
          resourceId: id,
          metadata: { findingId: rem.findingId },
          ipAddress: request.ip,
        });

        return { code: 200 as const };
      });

      if (outcome.code === 404) return reply.code(404).send({ error: "Remediation not found" });
      if (outcome.code === 403) return reply.code(403).send({ error: outcome.error });
      if (outcome.code === 409) {
        return reply.code(409).send({
          error: "Remediation cannot be approved until independent rescan passes without regressions.",
          currentStatus: outcome.currentStatus,
        });
      }

      return { ok: true, status: "approved", findingStatus: "verified_fixed" };
    }
  );

  // Create GitHub Pull Request for an approved remediation
  app.post(
    "/api/remediations/:id/create-pr",
    { preHandler: [requireAuth, requirePermission("remediation:approve")] },
    async (request, reply) => {
      const auth = request.auth!;
      const cfg = getConfig();
      const { id } = request.params as { id: string };

      if (!cfg.githubAppId || !cfg.githubPrivateKeyPem) {
        return reply.code(503).send({
          error: "GITHUB_APP_NOT_CONFIGURED",
          details: "GITHUB_APP_ID and GITHUB_PRIVATE_KEY_PEM are required to open remediation PRs.",
        });
      }

      const data = await withTenantTx(db, auth.organizationId, async (tx) => {
        const [rem] = await tx
          .select()
          .from(remediations)
          .where(and(eq(remediations.id, id), eq(remediations.organizationId, auth.organizationId)))
          .limit(1);
        if (!rem) return null;
        const [proj] = await tx
          .select()
          .from(projects)
          .where(eq(projects.id, rem.projectId))
          .limit(1);
        const [inst] = await tx
          .select()
          .from(githubInstallations)
          .where(eq(githubInstallations.organizationId, auth.organizationId))
          .limit(1);
        return { rem, proj, inst };
      });

      if (!data) return reply.code(404).send({ error: "Remediation not found" });
      if (data.rem.status !== "approved") {
        return reply.code(409).send({ error: "Remediation must be approved before creating a PR." });
      }
      if (!data.proj?.repoFullName || !data.inst) {
        return reply.code(400).send({ error: "Project repository or GitHub App installation not linked." });
      }

      const [owner, repo] = data.proj.repoFullName.split("/");
      const { token } = await exchangeInstallationToken(
        cfg.githubAppId,
        cfg.githubPrivateKeyPem,
        data.inst.installationId
      );
      const pr = await createRemediationPullRequest({
        installationToken: token,
        owner,
        repo,
        title: `VibeShield AutoFix: ${data.rem.id}`,
        headBranch: data.rem.branchName ?? `vibeshield/fix-${data.rem.id}`,
        baseBranch: data.proj.defaultBranch,
        body: `Verified remediation patch (SHA-256: \`${data.rem.verifiedPatchHash}\`).\n\n${data.rem.explanation}`,
      });

      await withTenantTx(db, auth.organizationId, async (tx) => {
        await tx
          .update(remediations)
          .set({ status: "pr_created", prNumber: pr.number, prUrl: pr.htmlUrl, updatedAt: new Date() })
          .where(eq(remediations.id, id));
        await recordAuditEvent(tx, {
          organizationId: auth.organizationId,
          actorUserId: auth.userId,
          action: "remediation.pr_created",
          resourceType: "remediation",
          resourceId: id,
          metadata: { prNumber: pr.number },
          ipAddress: request.ip,
        });
      });

      return { ok: true, prNumber: pr.number, prUrl: pr.htmlUrl };
    }
  );
}
