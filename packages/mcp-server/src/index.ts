#!/usr/bin/env node
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { scanDirectory } from "@vibeshield/scanner-core";
import { scanTextWithCustomRules, VIBESHIELD_RULES } from "@vibeshield/security-rules";
import { DEFAULT_POLICY, evaluateFindingsAgainstPolicy } from "@vibeshield/policy-engine";
import { redactSecrets } from "@vibeshield/shared-types";

const WORKSPACE_ROOT = fs.realpathSync(
  path.resolve(process.env.VIBESHIELD_WORKSPACE_ROOT || process.cwd())
);

export function resolveSafePath(inputPath: string): string {
  if (!inputPath || inputPath.includes("\0")) {
    throw new Error("Invalid path");
  }
  const candidate = path.resolve(WORKSPACE_ROOT, inputPath);
  const resolved = fs.existsSync(candidate) ? fs.realpathSync(candidate) : candidate;
  if (resolved !== WORKSPACE_ROOT && !resolved.startsWith(WORKSPACE_ROOT + path.sep)) {
    throw new Error("Access denied: path escapes authorized workspace root");
  }
  return resolved;
}

export function createVibeShieldMcpServer(): McpServer {
  const server = new McpServer({
    name: "vibeshield-mcp",
    version: "0.1.0",
  });

  server.tool(
    "scan_project",
    "Scan the authorized project directory for secrets, vulnerabilities, and misconfigurations",
    {
      targetPath: z.string().default("."),
    },
    async ({ targetPath }) => {
      const safeDir = resolveSafePath(targetPath);
      const res = await scanDirectory({
        targetDir: safeDir,
        organizationId: "mcp-local",
        projectId: "mcp-local",
        repository: path.basename(safeDir),
        enableExternalBinaries: true,
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                filesScanned: res.filesScanned,
                detectedTechnologies: res.detectedTechnologies,
                scanners: res.scanners,
                findings: res.findings,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.tool(
    "scan_file",
    "Scan a single file within the authorized workspace using deterministic VibeShield rules",
    {
      filePath: z.string().min(1),
    },
    async ({ filePath }) => {
      const safeFile = resolveSafePath(filePath);
      const content = fs.readFileSync(safeFile, "utf8");
      const matches = scanTextWithCustomRules(path.relative(WORKSPACE_ROOT, safeFile), content);
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              matches.map((m) => ({
                ruleId: m.rule.id,
                title: m.rule.title,
                severity: m.rule.severity,
                line: m.line,
                redactedEvidence: m.redactedEvidence,
                remediation: m.rule.recommendedRemediation,
              })),
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.tool(
    "scan_secrets",
    "Scan the project specifically for hardcoded secrets and credentials",
    { targetPath: z.string().default(".") },
    async ({ targetPath }) => {
      const safeDir = resolveSafePath(targetPath);
      const res = await scanDirectory({
        targetDir: safeDir,
        organizationId: "mcp-local",
        projectId: "mcp-local",
        repository: path.basename(safeDir),
      });
      const secretFindings = res.findings.filter((f) => f.category === "secrets");
      return {
        content: [{ type: "text", text: JSON.stringify(secretFindings, null, 2) }],
      };
    }
  );

  server.tool(
    "scan_dependencies",
    "Check project dependencies using OSV-Scanner / Trivy when installed",
    { targetPath: z.string().default(".") },
    async ({ targetPath }) => {
      const safeDir = resolveSafePath(targetPath);
      const res = await scanDirectory({
        targetDir: safeDir,
        organizationId: "mcp-local",
        projectId: "mcp-local",
        repository: path.basename(safeDir),
      });
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                scanners: res.scanners.filter((s) => s.scanner === "osv-scanner" || s.scanner === "trivy"),
                dependencyFindings: res.findings.filter((f) => f.category === "dependencies"),
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.tool(
    "check_security_policy",
    "Evaluate current project findings against VibeShield release-gate policy",
    { targetPath: z.string().default(".") },
    async ({ targetPath }) => {
      const safeDir = resolveSafePath(targetPath);
      const res = await scanDirectory({
        targetDir: safeDir,
        organizationId: "mcp-local",
        projectId: "mcp-local",
        repository: path.basename(safeDir),
      });
      const evaluation = evaluateFindingsAgainstPolicy(res.findings, DEFAULT_POLICY);
      return {
        content: [{ type: "text", text: JSON.stringify(evaluation, null, 2) }],
      };
    }
  );

  server.tool(
    "explain_finding",
    "Return detailed explanation, impact, and verification method for a VibeShield rule ID",
    { ruleId: z.string().min(1) },
    async ({ ruleId }) => {
      const rule = VIBESHIELD_RULES.find((r) => r.id.toLowerCase() === ruleId.toLowerCase());
      if (!rule) {
        return { content: [{ type: "text", text: `Rule ${ruleId} not found.` }] };
      }
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                id: rule.id,
                title: rule.title,
                severity: rule.severity,
                explanation: rule.explanation,
                potentialImpact: rule.potentialImpact,
                recommendedRemediation: rule.recommendedRemediation,
                verificationMethod: rule.verificationMethod,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.tool(
    "suggest_remediation",
    "Provide deterministic remediation steps for a finding without exposing secrets",
    {
      ruleId: z.string().min(1),
      codeSnippet: z.string().max(10_000).optional(),
    },
    async ({ ruleId, codeSnippet }) => {
      const rule = VIBESHIELD_RULES.find((r) => r.id.toLowerCase() === ruleId.toLowerCase());
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ruleId,
                remediation: rule?.recommendedRemediation ?? "Review and apply least-privilege security controls.",
                redactedSnippet: codeSnippet ? redactSecrets(codeSnippet) : undefined,
                requiresHumanApprovalForProd: true,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  server.tool(
    "verify_remediation",
    "Independently rescan proposed patched code in an isolated temp workspace to verify fix and check for regressions",
    {
      fileName: z.string().min(1).max(120),
      originalContent: z.string().max(200_000),
      patchedContent: z.string().max(200_000),
      targetRuleId: z.string().min(1),
    },
    async ({ fileName, originalContent, patchedContent, targetRuleId }) => {
      const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "vs-mcp-verify-"));
      try {
        const baseName = path.basename(fileName);
        const filePath = path.join(tempDir, baseName);
        fs.writeFileSync(filePath, originalContent, "utf8");
        const pre = await scanDirectory({
          targetDir: tempDir,
          organizationId: "mcp-verify",
          projectId: "mcp-verify",
          repository: "verify",
          enableExternalBinaries: false,
        });

        fs.writeFileSync(filePath, patchedContent, "utf8");
        const post = await scanDirectory({
          targetDir: tempDir,
          organizationId: "mcp-verify",
          projectId: "mcp-verify",
          repository: "verify",
          enableExternalBinaries: false,
        });

        const resolved = !post.findings.some((f) => f.ruleId === targetRuleId);
        const regressions = post.findings.filter(
          (pf) => !pre.findings.some((of) => of.ruleId === pf.ruleId)
        );
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  untrustedRepositoryData: true,
                  status:
                    resolved && regressions.length === 0
                      ? "rescan_passed_pending_human_approval"
                      : "rescan_failed",
                  targetRuleResolved: resolved,
                  regressionsIntroduced: regressions.map((r) => r.ruleId),
                },
                null,
                2
              ),
            },
          ],
        };
      } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
      }
    }
  );

  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]).includes("mcp-server");
if (isMain) {
  const server = createVibeShieldMcpServer();
  const transport = new StdioServerTransport();
  server.connect(transport).catch((err) => {
    console.error("MCP Server error:", err);
    process.exit(1);
  });
}
