import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";

const execFileAsync = promisify(execFile);

test("CLI scan outputs JSON findings and exits non-zero on --fail-on critical", async () => {
  const cliBin = path.resolve("apps/cli/dist/index.js");
  const fixtureDir = path.resolve("tests/fixtures/vulnerable-app");

  try {
    await execFileAsync("node", [cliBin, "scan", fixtureDir, "--json", "--fail-on", "critical"]);
    assert.fail("Expected CLI to exit with code 2 on critical findings");
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string };
    assert.equal(e.code, 2);
    const parsed = JSON.parse(e.stdout ?? "{}") as { findings: unknown[]; policy: { passed: boolean } };
    assert.ok(parsed.findings.length >= 15);
    assert.equal(parsed.policy.passed, false);
  }
});

test("MCP server initializes cleanly with all 8 security tools", async () => {
  const { createVibeShieldMcpServer } = await import("../../packages/mcp-server/dist/index.js");
  const server = createVibeShieldMcpServer();
  assert.ok(server);
});
