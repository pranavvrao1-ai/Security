import { Queue, Worker, type Job } from "bullmq";
import { Redis } from "ioredis";
import { ScanJobCoordinator, type SignedScanJob } from "./queue.js";

export const VIBESHIELD_SCAN_QUEUE = "vibeshield-scan-jobs";

export interface BullMqScanPayload {
  signedJob: SignedScanJob;
  targetDir?: string;
  triggerType: string;
}

export class BullMqScanDriver {
  private readonly connection: Redis;
  readonly queue: Queue<BullMqScanPayload>;
  private readonly coordinator: ScanJobCoordinator;

  constructor(redisUrl: string, signingKey: string) {
    this.connection = new Redis(redisUrl, { maxRetriesPerRequest: null });
    this.coordinator = new ScanJobCoordinator(signingKey);
    this.queue = new Queue<BullMqScanPayload>(VIBESHIELD_SCAN_QUEUE, {
      connection: this.connection,
      defaultJobOptions: {
        attempts: 3,
        backoff: { type: "exponential", delay: 2000 },
        removeOnComplete: 100,
        removeOnFail: 200,
      },
    });
  }

  async enqueue(payload: BullMqScanPayload): Promise<string> {
    if (!this.coordinator.verifyJob(payload.signedJob)) {
      throw new Error("Refusing to enqueue job with invalid or expired signature");
    }
    const job = await this.queue.add("scan", payload, {
      jobId: `${payload.signedJob.organizationId}:${payload.signedJob.idempotencyKey}`,
    });
    return job.id ?? payload.signedJob.jobId;
  }

  createWorker(
    processor: (job: Job<BullMqScanPayload>) => Promise<unknown>,
    concurrency = 3
  ): Worker<BullMqScanPayload> {
    return new Worker<BullMqScanPayload>(
      VIBESHIELD_SCAN_QUEUE,
      async (job) => {
        if (!this.coordinator.verifyJob(job.data.signedJob)) {
          throw new Error("Rejected scan job: HMAC signature verification failed");
        }
        await job.updateProgress({ heartbeatAt: new Date().toISOString() });
        return processor(job);
      },
      {
        connection: this.connection.duplicate(),
        concurrency,
      }
    );
  }

  async cancel(organizationId: string, idempotencyKey: string): Promise<boolean> {
    const job = await this.queue.getJob(`${organizationId}:${idempotencyKey}`);
    if (!job) return false;
    await job.remove();
    return true;
  }

  async close(): Promise<void> {
    await this.queue.close();
    await this.connection.quit();
  }
}
