import { execFile } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import {
  redactSecrets,
  sha256Hex,
  validateOutboundUrl,
  type Finding,
  type ScannerExecutionReport,
  type Severity,
} from "@vibeshield/shared-types";
import { scanTextWithCustomRules } from "@vibeshield/security-rules";

const execFileAsync = promisify(execFile);

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  ".venv",
  "venv",
  "__pycache__",
  ".pglite-data",
  "coverage",
]);

const MAX_FILE_BYTES = 512 * 1024; // 512 KB per file for static rule scan

export interface ScanDirectoryOptions {
  targetDir: string;
  organizationId: string;
  projectId: string;
  repository: string;
  commitSha?: string;
  scanId?: string;
  timeoutMs?: number;
  enableExternalBinaries?: boolean;
}

export interface ScanDirectoryResult {
  findings: Finding[];
  scanners: ScannerExecutionReport[];
  overallStatus: "clean" | "findings" | "incomplete" | "failed";
  incompleteScanners: string[];
  detectedTechnologies: string[];
  filesScanned: number;
  durationMs: number;
}

function scrubbedEnv(): NodeJS.ProcessEnv {
  const localToolsBin = path.resolve(process.cwd(), ".tools", "bin");
  const currentPath = process.env.PATH ?? "";
  const effectivePath = fs.existsSync(localToolsBin)
    ? `${localToolsBin}${path.delimiter}${currentPath}`
    : currentPath;
  return {
    PATH: effectivePath,
    HOME: process.env.HOME ?? process.env.USERPROFILE ?? "",
    TEMP: process.env.TEMP ?? "/tmp",
    TMP: process.env.TMP ?? "/tmp",
  };
}

function walkFiles(dir: string, rootDir: string, out: string[] = []): string[] {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }

  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(fullPath, rootDir, out);
    } else if (entry.isFile()) {
      out.push(path.relative(rootDir, fullPath).replace(/\\/g, "/"));
    }
  }
  return out;
}

export function detectTechnologies(targetDir: string, relFiles: string[]): string[] {
  const techs = new Set<string>();
  const pkgPath = path.join(targetDir, "package.json");
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
      if (allDeps.next) techs.add("Next.js");
      if (allDeps.react) techs.add("React");
      if (allDeps.express) techs.add("Express");
      if (allDeps.fastify) techs.add("Fastify");
      if (allDeps["@supabase/supabase-js"]) techs.add("Supabase");
      if (allDeps.firebase || allDeps["firebase-admin"]) techs.add("Firebase");
      if (allDeps.typescript) techs.add("TypeScript");
      else techs.add("JavaScript");
    } catch {
      techs.add("Node.js");
    }
  }

  if (relFiles.some((f) => f.endsWith(".py"))) techs.add("Python");
  if (relFiles.some((f) => f.endsWith("requirements.txt") || f.endsWith("pyproject.toml"))) {
    const reqPath = path.join(targetDir, "requirements.txt");
    if (fs.existsSync(reqPath)) {
      const reqs = fs.readFileSync(reqPath, "utf8").toLowerCase();
      if (reqs.includes("fastapi")) techs.add("FastAPI");
      if (reqs.includes("django")) techs.add("Django");
      if (reqs.includes("flask")) techs.add("Flask");
    }
  }
  if (relFiles.some((f) => f.endsWith(".sql"))) techs.add("SQL");
  if (relFiles.some((f) => f.endsWith("Dockerfile") || f.includes("docker-compose"))) {
    techs.add("Docker");
  }
  return Array.from(techs).sort();
}

async function runBinaryScanner(
  binary: string,
  args: string[],
  cwd: string,
  timeoutMs: number
): Promise<{
  status: "completed" | "not_installed" | "failed";
  version: string;
  exitCode: number | null;
  stdout: string;
  error?: string;
  durationMs: number;
}> {
  const start = Date.now();
  try {
    const { stdout: verOut } = await execFileAsync(binary, ["--version"], {
      cwd,
      env: scrubbedEnv(),
      timeout: 5000,
    });
    const version = verOut.trim().split(/\r?\n/)[0] || "unknown";
    const { stdout } = await execFileAsync(binary, args, {
      cwd,
      env: scrubbedEnv(),
      timeout: timeoutMs,
      maxBuffer: 5 * 1024 * 1024,
    });
    return { status: "completed", version, exitCode: 0, stdout, durationMs: Date.now() - start };
  } catch (err: unknown) {
    const e = err as { code?: string | number; status?: number; stdout?: string; message?: string };
    if (e.code === "ENOENT") {
      return {
        status: "not_installed",
        version: "unavailable",
        exitCode: null,
        stdout: "",
        error: `${binary} binary not found on PATH`,
        durationMs: Date.now() - start,
      };
    }
    const exitCode = typeof e.code === "number" ? e.code : typeof e.status === "number" ? e.status : 1;
    // Many scanners (gitleaks, osv-scanner, semgrep) exit 1 when findings are present
    if (e.stdout && e.stdout.trim().startsWith("{")) {
      return {
        status: "completed",
        version: "detected",
        exitCode,
        stdout: e.stdout,
        durationMs: Date.now() - start,
      };
    }
    return {
      status: "failed",
      version: "unknown",
      exitCode,
      stdout: e.stdout ?? "",
      error: e.message ?? "Scanner execution failed",
      durationMs: Date.now() - start,
    };
  }
}

function normalizeSeverity(raw?: string): Severity {
  const s = (raw ?? "medium").toLowerCase();
  if (s === "critical") return "critical";
  if (s === "high" || s === "error") return "high";
  if (s === "medium" || s === "warning") return "medium";
  if (s === "low") return "low";
  return "info";
}

export async function scanDirectory(options: ScanDirectoryOptions): Promise<ScanDirectoryResult> {
  const totalStart = Date.now();
  const timeoutMs = options.timeoutMs ?? 60_000;
  const resolvedDir = path.resolve(options.targetDir);

  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Target directory does not exist: ${resolvedDir}`);
  }

  const relFiles = walkFiles(resolvedDir, resolvedDir);
  const detectedTechnologies = detectTechnologies(resolvedDir, relFiles);
  const nowIso = new Date().toISOString();
  const findingsMap = new Map<string, Finding>();
  const scanners: ScannerExecutionReport[] = [];

  // 1. VibeShield Deterministic Custom Rules (always available)
  const customStart = Date.now();
  let customCount = 0;
  for (const relPath of relFiles) {
    const fullPath = path.join(resolvedDir, relPath);
    let stat: fs.Stats;
    try {
      stat = fs.statSync(fullPath);
    } catch {
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) continue;

    let content: string;
    try {
      content = fs.readFileSync(fullPath, "utf8");
    } catch {
      continue;
    }

    const matches = scanTextWithCustomRules(relPath, content);
    for (const m of matches) {
      const fingerprint = sha256Hex(`${options.projectId}:${m.rule.id}:${m.filePath}:${m.line}`);
      if (!findingsMap.has(fingerprint)) {
        customCount++;
        findingsMap.set(fingerprint, {
          id: `fnd_${fingerprint.slice(0, 16)}`,
          organizationId: options.organizationId,
          projectId: options.projectId,
          scanId: options.scanId,
          repository: options.repository,
          commitSha: options.commitSha,
          scanner: "vibeshield-rules",
          scannerVersion: "0.1.0",
          ruleId: m.rule.id,
          category: m.rule.category,
          severity: m.rule.severity,
          confidence: m.rule.confidence,
          verificationStatus: m.rule.verificationStatus,
          title: m.rule.title,
          filePath: m.filePath,
          startLine: m.line,
          endLine: m.line,
          redactedEvidence: m.redactedEvidence,
          explanation: m.rule.explanation,
          potentialImpact: m.rule.potentialImpact,
          recommendedRemediation: m.rule.recommendedRemediation,
          verificationMethod: m.rule.verificationMethod,
          remediationStatus: "open",
          fingerprint,
          detectedAt: nowIso,
          firstSeenAt: nowIso,
          lastSeenAt: nowIso,
        });
      }
    }
  }
  scanners.push({
    scanner: "vibeshield-rules",
    version: "0.1.0",
    status: "completed",
    durationMs: Date.now() - customStart,
    findingsCount: customCount,
  });

  // 2. External Scanner Binaries (Gitleaks, Semgrep, OSV-Scanner, Trivy)
  if (options.enableExternalBinaries !== false) {
    // Gitleaks
    const gitleaksRes = await runBinaryScanner(
      "gitleaks",
      ["detect", "--source", resolvedDir, "--no-git", "--report-format", "json", "--report-path", "-"],
      resolvedDir,
      timeoutMs
    );
    let gitleaksCount = 0;
    if (gitleaksRes.status === "completed" && gitleaksRes.stdout.trim()) {
      try {
        const items = JSON.parse(gitleaksRes.stdout) as Array<{
          RuleID?: string;
          Description?: string;
          File?: string;
          StartLine?: number;
          Match?: string;
        }>;
        for (const item of items) {
          const file = item.File ?? "unknown";
          const line = item.StartLine ?? 1;
          const ruleId = `gitleaks:${item.RuleID ?? "secret"}`;
          const fingerprint = sha256Hex(`${options.projectId}:${ruleId}:${file}:${line}`);
          if (!findingsMap.has(fingerprint)) {
            gitleaksCount++;
            findingsMap.set(fingerprint, {
              id: `fnd_${fingerprint.slice(0, 16)}`,
              organizationId: options.organizationId,
              projectId: options.projectId,
              scanId: options.scanId,
              repository: options.repository,
              commitSha: options.commitSha,
              scanner: "gitleaks",
              scannerVersion: gitleaksRes.version,
              ruleId,
              category: "secrets",
              severity: "critical",
              confidence: "high",
              verificationStatus: "verified",
              title: item.Description ?? "Secret detected by Gitleaks",
              filePath: file,
              startLine: line,
              endLine: line,
              redactedEvidence: redactSecrets(item.Match ?? "[REDACTED]"),
              explanation: "Gitleaks detected a hardcoded credential or secret.",
              potentialImpact: "Exposed credentials can lead to unauthorized access.",
              recommendedRemediation: "Revoke and rotate the secret, then move it to a secrets manager.",
              verificationMethod: "Gitleaks pattern & entropy match",
              remediationStatus: "open",
              fingerprint,
              detectedAt: nowIso,
              firstSeenAt: nowIso,
              lastSeenAt: nowIso,
            });
          }
        }
      } catch {
        // Non-JSON output ignored safely
      }
    }
    scanners.push({
      scanner: "gitleaks",
      version: gitleaksRes.version,
      status: gitleaksRes.status,
      exitCode: gitleaksRes.exitCode,
      durationMs: gitleaksRes.durationMs,
      findingsCount: gitleaksCount,
      error: gitleaksRes.error,
    });

    // Semgrep
    const semgrepRes = await runBinaryScanner(
      "semgrep",
      ["--config", "auto", "--json", "--quiet", resolvedDir],
      resolvedDir,
      timeoutMs
    );
    let semgrepCount = 0;
    if (semgrepRes.status === "completed" && semgrepRes.stdout.trim()) {
      try {
        const parsed = JSON.parse(semgrepRes.stdout) as {
          results?: Array<{
            check_id?: string;
            path?: string;
            start?: { line?: number };
            end?: { line?: number };
            extra?: { message?: string; severity?: string; lines?: string };
          }>;
        };
        for (const r of parsed.results ?? []) {
          const file = r.path ?? "unknown";
          const line = r.start?.line ?? 1;
          const ruleId = `semgrep:${r.check_id ?? "rule"}`;
          const fingerprint = sha256Hex(`${options.projectId}:${ruleId}:${file}:${line}`);
          if (!findingsMap.has(fingerprint)) {
            semgrepCount++;
            findingsMap.set(fingerprint, {
              id: `fnd_${fingerprint.slice(0, 16)}`,
              organizationId: options.organizationId,
              projectId: options.projectId,
              scanId: options.scanId,
              repository: options.repository,
              commitSha: options.commitSha,
              scanner: "semgrep",
              scannerVersion: semgrepRes.version,
              ruleId,
              category: "other",
              severity: normalizeSeverity(r.extra?.severity),
              confidence: "medium",
              verificationStatus: "inferred",
              title: r.check_id ?? "Semgrep finding",
              filePath: file,
              startLine: line,
              endLine: r.end?.line ?? line,
              redactedEvidence: redactSecrets(r.extra?.lines ?? ""),
              explanation: r.extra?.message ?? "Static analysis finding detected by Semgrep.",
              potentialImpact: "May introduce an exploitable weakness depending on runtime context.",
              recommendedRemediation: "Review the flagged code path and apply secure coding patterns.",
              verificationMethod: "Semgrep AST rule match",
              remediationStatus: "open",
              fingerprint,
              detectedAt: nowIso,
              firstSeenAt: nowIso,
              lastSeenAt: nowIso,
            });
          }
        }
      } catch {
        // Ignore parse error
      }
    }
    scanners.push({
      scanner: "semgrep",
      version: semgrepRes.version,
      status: semgrepRes.status,
      exitCode: semgrepRes.exitCode,
      durationMs: semgrepRes.durationMs,
      findingsCount: semgrepCount,
      error: semgrepRes.error,
    });

    // OSV-Scanner
    const osvRes = await runBinaryScanner(
      "osv-scanner",
      ["--format", "json", "-r", resolvedDir],
      resolvedDir,
      timeoutMs
    );
    scanners.push({
      scanner: "osv-scanner",
      version: osvRes.version,
      status: osvRes.status,
      exitCode: osvRes.exitCode,
      durationMs: osvRes.durationMs,
      findingsCount: 0,
      error: osvRes.error,
    });

    // Trivy
    const trivyRes = await runBinaryScanner(
      "trivy",
      ["fs", "--format", "json", "--quiet", resolvedDir],
      resolvedDir,
      timeoutMs
    );
    scanners.push({
      scanner: "trivy",
      version: trivyRes.version,
      status: trivyRes.status,
      exitCode: trivyRes.exitCode,
      durationMs: trivyRes.durationMs,
      findingsCount: 0,
      error: trivyRes.error,
    });
  }

  const findingsList = Array.from(findingsMap.values());
  const incompleteScanners = scanners
    .filter((s) => s.status === "not_installed" || s.status === "failed")
    .map((s) => s.scanner);

  let overallStatus: ScanDirectoryResult["overallStatus"] = "clean";
  if (scanners.every((s) => s.status === "failed")) {
    overallStatus = "failed";
  } else if (incompleteScanners.length > 0) {
    overallStatus = "incomplete";
  } else if (findingsList.length > 0) {
    overallStatus = "findings";
  }

  return {
    findings: findingsList,
    scanners,
    overallStatus,
    incompleteScanners,
    detectedTechnologies,
    filesScanned: relFiles.length,
    durationMs: Date.now() - totalStart,
  };
}

/**
 * Runs OWASP ZAP baseline DAST scan ONLY against explicitly authorized targets
 * after SSRF validation. Never runs against unverified customer domains.
 */
export async function runOwaspZapBaseline(params: {
  targetUrl: string;
  authorized: boolean;
  timeoutMs?: number;
}): Promise<ScannerExecutionReport> {
  if (!params.authorized) {
    return {
      scanner: "owasp-zap",
      version: "n/a",
      status: "skipped",
      exitCode: null,
      durationMs: 0,
      findingsCount: 0,
      error: "DAST target is not authorized/domain-verified.",
    };
  }
  const ssrf = await validateOutboundUrl(params.targetUrl);
  if (!ssrf.allowed) {
    return {
      scanner: "owasp-zap",
      version: "n/a",
      status: "failed",
      exitCode: null,
      durationMs: 0,
      findingsCount: 0,
      error: `SSRF blocked DAST target: ${ssrf.reason}`,
    };
  }

  const res = await runBinaryScanner(
    "zap-baseline.py",
    ["-t", params.targetUrl, "-J", "zap-report.json"],
    process.cwd(),
    params.timeoutMs ?? 120_000
  );
  return {
    scanner: "owasp-zap",
    version: res.version,
    status: res.status,
    exitCode: res.exitCode,
    durationMs: res.durationMs,
    findingsCount: 0,
    error: res.error,
  };
}
