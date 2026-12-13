import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { drizzle } from "drizzle-orm/node-postgres";
import { sql } from "drizzle-orm";
import { runMigrations, schema, withTenantTx } from "../../apps/api/dist/db/index.js";

const TEST_POSTGRES_URL = process.env.TEST_POSTGRES_URL;
const TEST_MIGRATION_URL = process.env.TEST_MIGRATION_URL;

test(
  "Real PostgreSQL 16: role separation (NOBYPASSRLS), FORCE RLS, and concurrent pool isolation",
  { skip: !TEST_POSTGRES_URL || !TEST_MIGRATION_URL },
  async () => {
    const ownerPool = new Pool({ connectionString: TEST_MIGRATION_URL });
    const appPool = new Pool({ connectionString: TEST_POSTGRES_URL, max: 5 });

    try {
      await runMigrations(async (s) => {
        await ownerPool.query(s);
      });

      // Verify runtime role is non-superuser and NOBYPASSRLS
      const roleRes = await appPool.query<{ rolsuper: boolean; rolbypassrls: boolean }>(
        "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
      );
      assert.equal(roleRes.rows[0].rolsuper, false, "Runtime DB role must NOT be superuser");
      assert.equal(roleRes.rows[0].rolbypassrls, false, "Runtime DB role must NOT have BYPASSRLS");

      const ownerDb = drizzle(ownerPool, { schema });
      const appDb = drizzle(appPool, { schema });

      await ownerDb
        .insert(schema.organizations)
        .values([
          { id: "org_pg_a", name: "PG Org A", slug: "pg-org-a" },
          { id: "org_pg_b", name: "PG Org B", slug: "pg-org-b" },
        ])
        .onConflictDoNothing();

      await withTenantTx(appDb, "org_pg_a", (tx) =>
        tx
          .insert(schema.projects)
          .values({ id: "prj_pg_a", organizationId: "org_pg_a", name: "PG A", slug: "pg-a" })
          .onConflictDoNothing()
      );
      await withTenantTx(appDb, "org_pg_b", (tx) =>
        tx
          .insert(schema.projects)
          .values({ id: "prj_pg_b", organizationId: "org_pg_b", name: "PG B", slug: "pg-b" })
          .onConflictDoNothing()
      );

      // Missing tenant context must fail closed (0 rows)
      const noContext = await appDb.select().from(schema.projects);
      assert.equal(noContext.length, 0);

      // Concurrent pooled queries must never leak tenant context
      const [rowsA, rowsB] = await Promise.all([
        withTenantTx(appDb, "org_pg_a", (tx) => tx.select().from(schema.projects)),
        withTenantTx(appDb, "org_pg_b", (tx) => tx.select().from(schema.projects)),
      ]);
      assert.equal(rowsA.length, 1);
      assert.equal(rowsA[0].id, "prj_pg_a");
      assert.equal(rowsB.length, 1);
      assert.equal(rowsB[0].id, "prj_pg_b");
      void sql;
    } finally {
      await appPool.end();
      await ownerPool.end();
    }
  }
);
