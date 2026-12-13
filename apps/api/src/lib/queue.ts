import crypto from "node:crypto";
import { and, eq } from "drizzle-orm";
import { constantTimeEqualUtf8, randomToken } from "@vibeshield/shared-types";
import type { VibeShieldDb } from "../db/index.js";
import { withTenantTx } from "../db/index.js";
import { scanJobs, scans } from "../db/schema.js";

export interface SignedScanJob {
  jobId: string;
  organizationId: string;
  projectId: string;
  scanId: string;
  idempotencyKey: string;
  issuedAt: number;
  expiresAt: number;
  signature: string;
}

const MAX_CONCURRENT_PER_TENANT = 3;

export class ScanJobCoordinator {
  private readonly activeByOrg = new Map<string, Set<string>>();
  private readonly signingKey: string;

  constructor(signingKey: string) {
    this.signingKey = signingKey;
  }

  signJob(params: {
    jobId: string;
    organizationId: string;
    projectId: string;
    scanId: string;
    idempotencyKey: string;
    ttlMs?: number;
  }): SignedScanJob {
    const issuedAt = Date.now();
    const expiresAt = issuedAt + (params.ttlMs ?? 5 * 60_000);
    const payload = `${params.jobId}:${params.organizationId}:${params.projectId}:${params.scanId}:${params.idempotencyKey}:${issuedAt}:${expiresAt}`;
    const signature = crypto.createHmac("sha256", this.signingKey).update(payload).digest("hex");
    return { ...params, issuedAt, expiresAt, signature };
  }

  verifyJob(job: SignedScanJob): boolean {
    if (Date.now() > job.expiresAt) return false;
    const payload = `${job.jobId}:${job.organizationId}:${job.projectId}:${job.scanId}:${job.idempotencyKey}:${job.issuedAt}:${job.expiresAt}`;
    const expected = crypto.createHmac("sha256", this.signingKey).update(payload).digest("hex");
    return constantTimeEqualUtf8(job.signature, expected);
  }

  async enqueueDurableJob(
    db: VibeShieldDb,
    params: {
      organizationId: string;
      projectId: string;
      scanId: string;
      idempotencyKey: string;
    }
  ): Promise<{ enqueued: boolean; job?: SignedScanJob; existingJobId?: string; reason?: string }> {
    const active = this.activeByOrg.get(params.organizationId) ?? new Set<string>();
    if (active.size >= MAX_CONCURRENT_PER_TENANT) {
      return {
        enqueued: false,
        reason: `Per-tenant concurrency limit (${MAX_CONCURRENT_PER_TENANT}) reached`,
      };
    }

    return withTenantTx(db, params.organizationId, async (tx) => {
      const [existing] = await tx
        .select()
        .from(scanJobs)
        .where(
          and(
            eq(scanJobs.organizationId, params.organizationId),
            eq(scanJobs.idempotencyKey, params.idempotencyKey)
          )
        )
        .limit(1);

      if (existing) {
        return {
          enqueued: false,
          existingJobId: existing.id,
          reason: "Duplicate idempotencyKey",
        };
      }

      const jobId = `job_${randomToken(12)}`;
      const signed = this.signJob({ jobId, ...params });

      await tx.insert(scanJobs).values({
        id: jobId,
        organizationId: params.organizationId,
        projectId: params.projectId,
        scanId: params.scanId,
        idempotencyKey: params.idempotencyKey,
        signedPayloadJson: JSON.stringify(signed),
        status: "queued",
      });

      active.add(jobId);
      this.activeByOrg.set(params.organizationId, active);
      return { enqueued: true, job: signed };
    });
  }

  async claimJob(db: VibeShieldDb, organizationId: string, jobId: string, workerId: string): Promise<boolean> {
    return withTenantTx(db, organizationId, async (tx) => {
      const [row] = await tx
        .select()
        .from(scanJobs)
        .where(and(eq(scanJobs.id, jobId), eq(scanJobs.organizationId, organizationId)))
        .limit(1);
      if (!row || (row.status !== "queued" && row.status !== "failed")) return false;
      const signed = JSON.parse(row.signedPayloadJson) as SignedScanJob;
      if (!this.verifyJob(signed)) return false;

      await tx
        .update(scanJobs)
        .set({
          status: "running",
          workerId,
          attempts: row.attempts + 1,
          heartbeatAt: new Date(),
          updatedAt: new Date(),
        })
        .where(eq(scanJobs.id, jobId));
      return true;
    });
  }

  async heartbeatJob(db: VibeShieldDb, organizationId: string, jobId: string): Promise<void> {
    await withTenantTx(db, organizationId, (tx) =>
      tx
        .update(scanJobs)
        .set({ heartbeatAt: new Date(), updatedAt: new Date() })
        .where(and(eq(scanJobs.id, jobId), eq(scanJobs.organizationId, organizationId)))
    );
  }

  async completeJob(db: VibeShieldDb, organizationId: string, jobId: string): Promise<void> {
    this.releaseTenantSlot(organizationId, jobId);
    await withTenantTx(db, organizationId, (tx) =>
      tx
        .update(scanJobs)
        .set({ status: "completed", updatedAt: new Date() })
        .where(and(eq(scanJobs.id, jobId), eq(scanJobs.organizationId, organizationId)))
    );
  }

  async failJob(db: VibeShieldDb, organizationId: string, jobId: string, errorMessage: string): Promise<string> {
    this.releaseTenantSlot(organizationId, jobId);
    return withTenantTx(db, organizationId, async (tx) => {
      const [row] = await tx
        .select()
        .from(scanJobs)
        .where(and(eq(scanJobs.id, jobId), eq(scanJobs.organizationId, organizationId)))
        .limit(1);
      const nextStatus = row && row.attempts >= row.maxAttempts ? "dead_letter" : "failed";
      await tx
        .update(scanJobs)
        .set({ status: nextStatus, errorMessage, updatedAt: new Date() })
        .where(eq(scanJobs.id, jobId));
      return nextStatus;
    });
  }

  async cancelScan(db: VibeShieldDb, organizationId: string, scanId: string): Promise<void> {
    await withTenantTx(db, organizationId, async (tx) => {
      const jobs = await tx
        .select()
        .from(scanJobs)
        .where(and(eq(scanJobs.scanId, scanId), eq(scanJobs.organizationId, organizationId)));
      for (const j of jobs) {
        this.releaseTenantSlot(organizationId, j.id);
        await tx
          .update(scanJobs)
          .set({ status: "cancelled", updatedAt: new Date() })
          .where(eq(scanJobs.id, j.id));
      }
      await tx
        .update(scans)
        .set({ status: "cancelled", completedAt: new Date() })
        .where(and(eq(scans.id, scanId), eq(scans.organizationId, organizationId)));
    });
  }

  releaseTenantSlot(organizationId: string, jobId: string): void {
    const active = this.activeByOrg.get(organizationId);
    if (active) {
      active.delete(jobId);
      if (active.size === 0) this.activeByOrg.delete(organizationId);
    }
  }
}
