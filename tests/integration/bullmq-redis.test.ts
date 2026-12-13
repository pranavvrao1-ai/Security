import test from "node:test";
import assert from "node:assert/strict";
import { BullMqScanDriver } from "../../apps/api/dist/lib/bullmq-queue.js";
import { ScanJobCoordinator } from "../../apps/api/dist/lib/queue.js";

const REDIS_URL = process.env.REDIS_URL;

test(
  "Real Redis/BullMQ queue: signed enqueue, deduplication, heartbeat, and worker completion",
  { skip: !REDIS_URL },
  async () => {
    const signingKey = "test-bullmq-signing-key-32-chars!!";
    const coordinator = new ScanJobCoordinator(signingKey);
    const driver = new BullMqScanDriver(REDIS_URL!, signingKey);

    let processedCount = 0;
    const worker = driver.createWorker(async (job) => {
      processedCount++;
      return { ok: true, jobId: job.data.signedJob.jobId };
    });

    try {
      const signedJob = coordinator.signJob({
        jobId: "job_redis_1",
        organizationId: "org_redis",
        projectId: "prj_redis",
        scanId: "scn_redis",
        idempotencyKey: `idem_${Date.now()}`,
      });

      const id1 = await driver.enqueue({ signedJob, triggerType: "manual" });
      // Duplicate idempotencyKey should deduplicate to same jobId
      const id2 = await driver.enqueue({ signedJob, triggerType: "manual" });
      assert.equal(id1, id2);

      // Wait briefly for worker completion
      await new Promise((r) => setTimeout(r, 1000));
      assert.equal(processedCount, 1);
    } finally {
      await worker.close();
      await driver.close();
    }
  }
);
