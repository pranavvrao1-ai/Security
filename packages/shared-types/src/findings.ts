import { z } from "zod";

export const SeveritySchema = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof SeveritySchema>;

export const ConfidenceSchema = z.enum(["high", "medium", "low"]);
export type Confidence = z.infer<typeof ConfidenceSchema>;

export const VerificationStatusSchema = z.enum([
  "verified",
  "inferred",
  "unverified",
  "not_applicable",
]);
export type VerificationStatus = z.infer<typeof VerificationStatusSchema>;

export const RemediationStatusSchema = z.enum([
  "open",
  "in_progress",
  "pr_created",
  "awaiting_approval",
  "verified_fixed",
  "accepted_risk",
  "false_positive",
  "reopened",
]);
export type RemediationStatus = z.infer<typeof RemediationStatusSchema>;

export const VulnerabilityCategorySchema = z.enum([
  "secrets",
  "authentication",
  "authorization",
  "database",
  "injection",
  "xss",
  "csrf",
  "ssrf",
  "dependencies",
  "configuration",
  "headers_cors",
  "file_upload",
  "ai_agent_security",
  "cryptography",
  "rate_limiting",
  "other",
]);
export type VulnerabilityCategory = z.infer<typeof VulnerabilityCategorySchema>;

export const FindingSchema = z.object({
  id: z.string(),
  organizationId: z.string(),
  projectId: z.string(),
  scanId: z.string().optional(),
  repository: z.string(),
  commitSha: z.string().optional(),
  scanner: z.string(),
  scannerVersion: z.string(),
  ruleId: z.string(),
  category: VulnerabilityCategorySchema,
  severity: SeveritySchema,
  confidence: ConfidenceSchema,
  verificationStatus: VerificationStatusSchema,
  title: z.string(),
  filePath: z.string().optional(),
  startLine: z.number().int().positive().optional(),
  endLine: z.number().int().positive().optional(),
  redactedEvidence: z.string(),
  explanation: z.string(),
  potentialImpact: z.string(),
  recommendedRemediation: z.string(),
  verificationMethod: z.string(),
  remediationStatus: RemediationStatusSchema.default("open"),
  fingerprint: z.string(),
  detectedAt: z.string(),
  firstSeenAt: z.string(),
  lastSeenAt: z.string(),
});

export type Finding = z.infer<typeof FindingSchema>;

export interface ScannerExecutionReport {
  scanner: string;
  version: string;
  status: "completed" | "not_installed" | "failed" | "skipped";
  exitCode?: number | null;
  durationMs: number;
  findingsCount: number;
  error?: string;
}
