import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { scanDirectory } from "../../packages/scanner-core/dist/index.js";

test("Precision and Recall benchmark across positive (vulnerable-app) and negative (clean-app) fixtures", async () => {
  const expectedPositiveRules = [
    "VS-SEC-001",
    "VS-SEC-002",
    "VS-SEC-003",
    "VS-SEC-004",
    "VS-SEC-005",
    "VS-SEC-006",
    "VS-AUTH-001",
    "VS-AUTH-002",
    "VS-AUTH-003",
    "VS-AUTH-004",
    "VS-DB-001",
    "VS-DB-002",
    "VS-DB-003",
    "VS-INJ-001",
    "VS-WEB-001",
    "VS-WEB-002",
    "VS-WEB-003",
    "VS-WEB-004",
    "VS-SSRF-001",
    "VS-AI-001",
    "VS-AI-002",
  ];

  const vulnRes = await scanDirectory({
    targetDir: path.resolve("tests/fixtures/vulnerable-app"),
    organizationId: "bench",
    projectId: "bench-vuln",
    repository: "vulnerable-app",
    enableExternalBinaries: false,
  });

  const cleanRes = await scanDirectory({
    targetDir: path.resolve("tests/fixtures/clean-app"),
    organizationId: "bench",
    projectId: "bench-clean",
    repository: "clean-app",
    enableExternalBinaries: false,
  });

  const detectedRules = new Set(vulnRes.findings.map((f) => f.ruleId));
  const truePositives = expectedPositiveRules.filter((r) => detectedRules.has(r)).length;
  const falseNegatives = expectedPositiveRules.length - truePositives;
  const falsePositives = cleanRes.findings.length;

  const precision = truePositives / (truePositives + falsePositives);
  const recall = truePositives / (truePositives + falseNegatives);

  assert.equal(falsePositives, 0, `Unexpected false positives on clean-app: ${JSON.stringify(cleanRes.findings)}`);
  assert.ok(precision >= 0.95, `Precision ${precision} below 0.95`);
  assert.ok(recall >= 0.95, `Recall ${recall} below 0.95`);
});
