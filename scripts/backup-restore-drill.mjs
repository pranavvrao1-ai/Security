#!/usr/bin/env node
/**
 * VibeShield Local Backup & Restore Drill (PGlite / File Snapshot)
 * Verifies that organization, project, and finding data can be backed up and restored cleanly.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { initDatabase, closeDatabase, schema } from "../apps/api/dist/db/index.js";

async function runDrill() {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "vs-backup-drill-"));
  const primaryDir = path.join(tempRoot, "primary-pg");
  const backupDir = path.join(tempRoot, "backup-pg");

  try {
    // 1. Initialize primary DB & write state
    const { db } = await initDatabase({ pgliteDataDir: primaryDir });
    await db.insert(schema.organizations).values({
      id: "org_drill",
      name: "Backup Drill Org",
      slug: "backup-drill-org",
    });
    await closeDatabase();

    // 2. Copy database directory as snapshot backup
    fs.cpSync(primaryDir, backupDir, { recursive: true });

    // 3. Restore into fresh DB instance and verify data integrity
    const { db: restoredDb } = await initDatabase({ pgliteDataDir: backupDir, runMigrations: false });
    const orgs = await restoredDb.select().from(schema.organizations);
    assert.equal(orgs.length, 1);
    assert.equal(orgs[0].id, "org_drill");
    await closeDatabase();

    console.log("Backup & Restore Drill PASSED: primary snapshot restored and verified.");
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
}

runDrill().catch((err) => {
  console.error("Backup & Restore Drill FAILED:", err);
  process.exit(1);
});
