import test from "node:test";
import assert from "node:assert/strict";
import { initDatabase, closeDatabase, schema } from "../../apps/api/dist/db/index.js";
import { ScanJobCoordinator } from "../../apps/api/dist/lib/queue.js";

test("ScanJobCoordinator: signed jobs, tamper rejection, idempotency, concurrency limit, retries, dead-letter, and cancellation", async () => {
  const { db } = await initDatabase({ driver: "pglite", pgliteDataDir: ":memory:" });
  const coordinator = new ScanJobCoordinator("test-queue-signing-secret-32chars!");

  try {
    await db.insert(schema.organizations).values({
      id: "org_q1",
      name: "Queue Org",
      slug: "queue-org",
    });
    await db.insert(schema.projects).values({
      id: "prj_q1",
      organizationId: "org_q1",
      name: "Queue Proj",
      slug: "queue-proj",
    });
    await db.insert(schema.scans).values({
      id: "scn_q1",
      organizationId: "org_q1",
      projectId: "prj_q1",
      triggerType: "manual",
      status: "queued",
    });

    // 1. Enqueue & verify HMAC signature + tamper rejection
    const res1 = await coordinator.enqueueDurableJob(db, {
      organizationId: "org_q1",
      projectId: "prj_q1",
      scanId: "scn_q1",
      idempotencyKey: "idem-1",
    });
    assert.equal(res1.enqueued, true);
    assert.ok(res1.job);
    assert.equal(coordinator.verifyJob(res1.job), true);
    assert.equal(coordinator.verifyJob({ ...res1.job, signature: "tampered" }), false);

    // 2. Duplicate idempotencyKey rejected
    const dup = await coordinator.enqueueDurableJob(db, {
      organizationId: "org_q1",
      projectId: "prj_q1",
      scanId: "scn_q1",
      idempotencyKey: "idem-1",
    });
    assert.equal(dup.enqueued, false);
    assert.equal(dup.existingJobId, res1.job.jobId);

    // 3. Per-tenant concurrency limit (max 3)
    const res2 = await coordinator.enqueueDurableJob(db, {
      organizationId: "org_q1",
      projectId: "prj_q1",
      scanId: "scn_q1",
      idempotencyKey: "idem-2",
    });
    const res3 = await coordinator.enqueueDurableJob(db, {
      organizationId: "org_q1",
      projectId: "prj_q1",
      scanId: "scn_q1",
      idempotencyKey: "idem-3",
    });
    assert.equal(res2.enqueued, true);
    assert.equal(res3.enqueued, true);

    const res4 = await coordinator.enqueueDurableJob(db, {
      organizationId: "org_q1",
      projectId: "prj_q1",
      scanId: "scn_q1",
      idempotencyKey: "idem-4",
    });
    assert.equal(res4.enqueued, false);
    assert.match(res4.reason ?? "", /concurrency limit/i);

    // 4. Claim, heartbeat, retry -> dead_letter after maxAttempts (3)
    const claimed1 = await coordinator.claimJob(db, "org_q1", res1.job.jobId, "worker-1");
    assert.equal(claimed1, true);
    await coordinator.heartbeatJob(db, "org_q1", res1.job.jobId);

    assert.equal(await coordinator.failJob(db, "org_q1", res1.job.jobId, "err 1"), "failed");
    await coordinator.claimJob(db, "org_q1", res1.job.jobId, "worker-1");
    assert.equal(await coordinator.failJob(db, "org_q1", res1.job.jobId, "err 2"), "failed");
    await coordinator.claimJob(db, "org_q1", res1.job.jobId, "worker-1");
    assert.equal(await coordinator.failJob(db, "org_q1", res1.job.jobId, "err 3"), "dead_letter");

    // 5. Cancel remaining scan jobs
    await coordinator.cancelScan(db, "org_q1", "scn_q1");
  } finally {
    await closeDatabase();
  }
});
