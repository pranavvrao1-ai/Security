import test from "node:test";
import assert from "node:assert/strict";
import { sql } from "drizzle-orm";
import { initDatabase, closeDatabase, withTenantTx, schema } from "../../apps/api/dist/db/index.js";

test("PostgreSQL RLS enforces strict tenant isolation at the SQL layer without WHERE clauses", async () => {
  const { db } = await initDatabase({ driver: "pglite", pgliteDataDir: ":memory:" });

  try {
    // Seed Org A and Org B
    await db.insert(schema.organizations).values([
      { id: "org_rls_a", name: "RLS Org A", slug: "rls-org-a" },
      { id: "org_rls_b", name: "RLS Org B", slug: "rls-org-b" },
    ]);

    await withTenantTx(db, "org_rls_a", (tx) =>
      tx.insert(schema.projects).values({
        id: "prj_rls_a",
        organizationId: "org_rls_a",
        name: "Secret Project A",
        slug: "secret-a",
      })
    );

    await withTenantTx(db, "org_rls_b", (tx) =>
      tx.insert(schema.projects).values({
        id: "prj_rls_b",
        organizationId: "org_rls_b",
        name: "Secret Project B",
        slug: "secret-b",
      })
    );

    // 1. Unset app.current_org_id under non-superuser role -> must return 0 rows
    const noTenantRows = await db.transaction(async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE vibeshield_app`);
      return tx.select().from(schema.projects);
    });
    assert.equal(noTenantRows.length, 0, "RLS must fail closed when app.current_org_id is unset");

    // 2. Unset app.current_org_id insert under non-superuser role -> must be rejected by RLS WITH CHECK
    await assert.rejects(async () => {
      await db.transaction(async (tx) => {
        await tx.execute(sql`SET LOCAL ROLE vibeshield_app`);
        await tx.insert(schema.projects).values({
          id: "prj_evil",
          organizationId: "org_rls_a",
          name: "Evil",
          slug: "evil",
        });
      });
    });

    // 3. Query WITHOUT WHERE clause inside Org A tenant tx under non-superuser role -> ONLY Org A rows
    const orgARows = await withTenantTx(db, "org_rls_a", async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE vibeshield_app`);
      return tx.select().from(schema.projects);
    });
    assert.equal(orgARows.length, 1);
    assert.equal(orgARows[0].id, "prj_rls_a");

    // 4. Subsequent query in Org B tenant tx -> zero context leakage from Org A, ONLY Org B rows
    const orgBRows = await withTenantTx(db, "org_rls_b", async (tx) => {
      await tx.execute(sql`SET LOCAL ROLE vibeshield_app`);
      return tx.select().from(schema.projects);
    });
    assert.equal(orgBRows.length, 1);
    assert.equal(orgBRows[0].id, "prj_rls_b");
  } finally {
    await closeDatabase();
  }
});
