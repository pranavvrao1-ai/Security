#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { Command } from "commander";
import pc from "picocolors";
import { scanDirectory, detectTechnologies } from "@vibeshield/scanner-core";
import { DEFAULT_POLICY, evaluateFindingsAgainstPolicy } from "@vibeshield/policy-engine";

const program = new Command();

program
  .name("vibeshield")
  .description("VibeShield — Complete-lifecycle security autopilot for AI-built applications")
  .version("0.1.0");

program
  .command("init")
  .description("Initialize VibeShield local security policy (.vibeshield.json) and pre-commit hook")
  .option("--pre-commit", "Install .git/hooks/pre-commit check")
  .action((opts: { preCommit?: boolean }) => {
    const cwd = process.cwd();
    const configPath = path.join(cwd, ".vibeshield.json");
    if (!fs.existsSync(configPath)) {
      fs.writeFileSync(
        configPath,
        JSON.stringify(
          {
            version: 1,
            policy: DEFAULT_POLICY,
            uploadRequiresExplicitFlag: true,
          },
          null,
          2
        )
      );
      console.log(pc.green("Created .vibeshield.json"));
    } else {
      console.log(pc.yellow(".vibeshield.json already exists"));
    }

    if (opts.preCommit && fs.existsSync(path.join(cwd, ".git", "hooks"))) {
      const hookPath = path.join(cwd, ".git", "hooks", "pre-commit");
      fs.writeFileSync(
        hookPath,
        "#!/bin/sh\nnpx vibeshield scan . --fail-on critical\n",
        { mode: 0o755 }
      );
      console.log(pc.green("Installed VibeShield pre-commit hook."));
    }
  });

async function runCliScan(
  targetDir: string,
  opts: { json?: boolean; failOn?: string; categoryFilter?: string }
) {
  const resolved = path.resolve(targetDir || ".");
  const result = await scanDirectory({
    targetDir: resolved,
    organizationId: "local",
    projectId: "local",
    repository: path.basename(resolved),
  });

  const filtered = opts.categoryFilter
    ? result.findings.filter((f) => f.category === opts.categoryFilter)
    : result.findings;

  const evalRes = evaluateFindingsAgainstPolicy(filtered, DEFAULT_POLICY);

  if (opts.json) {
    console.log(JSON.stringify({ ...result, findings: filtered, policy: evalRes }, null, 2));
  } else {
    console.log(pc.bold(`\nVibeShield Security Scan: ${resolved}`));
    console.log(
      `Technologies: ${result.detectedTechnologies.join(", ") || "None detected"} | Files: ${result.filesScanned} | Duration: ${result.durationMs}ms`
    );
    console.log(
      `Scanners: ${result.scanners.map((s) => `${s.scanner}(${s.status})`).join(", ")}\n`
    );

    if (filtered.length === 0) {
      console.log(pc.green("No findings detected by active scanners."));
    } else {
      for (const f of filtered) {
        const sevColor =
          f.severity === "critical"
            ? pc.red
            : f.severity === "high"
            ? pc.yellow
            : pc.cyan;
        console.log(
          `${sevColor(`[${f.severity.toUpperCase()}]`)} ${pc.bold(f.ruleId)} ${f.title}`
        );
        console.log(`  Location: ${f.filePath ?? "unknown"}:${f.startLine ?? 1}`);
        console.log(`  Evidence: ${f.redactedEvidence}`);
        console.log(`  Fix:      ${f.recommendedRemediation}\n`);
      }
    }
  }

  const failOn = opts.failOn?.toLowerCase();
  if (failOn === "critical" && evalRes.countsBySeverity.critical > 0) process.exit(2);
  if (failOn === "high" && (evalRes.countsBySeverity.critical > 0 || evalRes.countsBySeverity.high > 0))
    process.exit(2);
}

program
  .command("scan [dir]")
  .description("Run full VibeShield security scan on a local directory")
  .option("--json", "Output JSON")
  .option("--fail-on <severity>", "Exit non-zero on critical or high findings")
  .action((dir: string | undefined, opts: { json?: boolean; failOn?: string }) =>
    runCliScan(dir ?? ".", opts)
  );

program
  .command("secrets [dir]")
  .description("Scan for hardcoded secrets and credentials")
  .option("--json", "Output JSON")
  .action((dir: string | undefined, opts: { json?: boolean }) =>
    runCliScan(dir ?? ".", { ...opts, categoryFilter: "secrets" })
  );

program
  .command("dependencies [dir]")
  .description("Scan project dependencies for known vulnerabilities")
  .option("--json", "Output JSON")
  .action((dir: string | undefined, opts: { json?: boolean }) =>
    runCliScan(dir ?? ".", { ...opts, categoryFilter: "dependencies" })
  );

program
  .command("config [dir]")
  .description("Inspect configuration and infrastructure security posture")
  .option("--json", "Output JSON")
  .action((dir: string | undefined, opts: { json?: boolean }) =>
    runCliScan(dir ?? ".", { ...opts, categoryFilter: "configuration" })
  );

program
  .command("report [dir]")
  .description("Generate a JSON Security Passport report for the local project")
  .action(async (dir: string | undefined) => {
    const resolved = path.resolve(dir ?? ".");
    const result = await scanDirectory({
      targetDir: resolved,
      organizationId: "local",
      projectId: "local",
      repository: path.basename(resolved),
    });
    console.log(
      JSON.stringify(
        {
          passportVersion: "1.0",
          generatedAt: new Date().toISOString(),
          target: resolved,
          detectedTechnologies: result.detectedTechnologies,
          scanners: result.scanners,
          findingsCount: result.findings.length,
          findings: result.findings,
        },
        null,
        2
      )
    );
  });

program
  .command("fix <ruleId>")
  .description("Show remediation guidance for a VibeShield rule ID")
  .action(async (ruleId: string) => {
    const { VIBESHIELD_RULES } = await import("@vibeshield/security-rules");
    const rule = VIBESHIELD_RULES.find((r) => r.id.toLowerCase() === ruleId.toLowerCase());
    if (!rule) {
      console.error(pc.red(`Unknown rule ID: ${ruleId}`));
      process.exit(1);
    }
    console.log(pc.bold(`${rule.id}: ${rule.title}`));
    console.log(`Explanation: ${rule.explanation}`);
    console.log(`Impact:      ${rule.potentialImpact}`);
    console.log(`Remediation: ${rule.recommendedRemediation}`);
  });

program
  .command("status")
  .description("Check local VibeShield configuration and detected project stack")
  .action(() => {
    const cwd = process.cwd();
    const hasConfig = fs.existsSync(path.join(cwd, ".vibeshield.json"));
    const techs = detectTechnologies(cwd, fs.readdirSync(cwd));
    console.log(`Workspace: ${cwd}`);
    console.log(`Config (.vibeshield.json): ${hasConfig ? "present" : "not initialized"}`);
    console.log(`Detected stack: ${techs.join(", ") || "none"}`);
  });

program.parseAsync(process.argv).catch((err) => {
  console.error(pc.red(err instanceof Error ? err.message : String(err)));
  process.exit(1);
});
