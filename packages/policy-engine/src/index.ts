import type { Finding, Severity } from "@vibeshield/shared-types";

export interface OrganizationPolicy {
  blockCriticalOnPr: boolean;
  blockHighOnPr: boolean;
  requireMfaForAdmins: boolean;
  requireHumanApprovalForAutofix: boolean;
  allowedAiProviders: string[];
}

export const DEFAULT_POLICY: OrganizationPolicy = {
  blockCriticalOnPr: true,
  blockHighOnPr: false,
  requireMfaForAdmins: true,
  requireHumanApprovalForAutofix: true,
  allowedAiProviders: ["none"],
};

export interface PolicyEvaluationResult {
  passed: boolean;
  blockedReasons: string[];
  countsBySeverity: Record<Severity, number>;
}

export function evaluateFindingsAgainstPolicy(
  findings: Pick<Finding, "severity" | "remediationStatus" | "title">[],
  policy: OrganizationPolicy
): PolicyEvaluationResult {
  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const f of findings) {
    if (f.remediationStatus === "verified_fixed" || f.remediationStatus === "false_positive") {
      continue;
    }
    countsBySeverity[f.severity] = (countsBySeverity[f.severity] ?? 0) + 1;
  }

  const blockedReasons: string[] = [];
  if (policy.blockCriticalOnPr && countsBySeverity.critical > 0) {
    blockedReasons.push(
      `Policy blocks PR: ${countsBySeverity.critical} open critical finding(s) detected.`
    );
  }
  if (policy.blockHighOnPr && countsBySeverity.high > 0) {
    blockedReasons.push(
      `Policy blocks PR: ${countsBySeverity.high} open high finding(s) detected.`
    );
  }

  return {
    passed: blockedReasons.length === 0,
    blockedReasons,
    countsBySeverity,
  };
}
