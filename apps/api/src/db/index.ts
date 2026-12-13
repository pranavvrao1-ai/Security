import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PGlite } from "@electric-sql/pglite";
import { drizzle as drizzlePglite, type PgliteDatabase } from "drizzle-orm/pglite";
import { drizzle as drizzlePg, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { sql } from "drizzle-orm";
import * as schema from "./schema.js";

export type VibeShieldDb =
  | PgliteDatabase<typeof schema>
  | NodePgDatabase<typeof schema>;

let cachedDb: VibeShieldDb | null = null;
let cachedRawExec: ((sql: string) => Promise<void>) | null = null;
let cachedPool: Pool | null = null;
let cachedPglite: PGlite | null = null;

export async function initDatabase(options?: {
  driver?: "pglite" | "postgres";
  pgliteDataDir?: string;
  databaseUrl?: string;
  runMigrations?: boolean;
}): Promise<{ db: VibeShieldDb; execSql: (sql: string) => Promise<void> }> {
  if (cachedDb && cachedRawExec) {
    return { db: cachedDb, execSql: cachedRawExec };
  }

  const driver = options?.driver ?? (process.env.DB_DRIVER === "postgres" ? "postgres" : "pglite");

  if (driver === "postgres") {
    const connectionString = options?.databaseUrl ?? process.env.DATABASE_URL;
    if (!connectionString) {
      throw new Error("DATABASE_URL is required when DB_DRIVER=postgres");
    }
    cachedPool = new Pool({ connectionString });
    cachedDb = drizzlePg(cachedPool, { schema });
    cachedRawExec = async (sql: string) => {
      await cachedPool!.query(sql);
    };
  } else {
    const dataDir =
      options?.pgliteDataDir ?? process.env.PGLITE_DATA_DIR ?? path.resolve(process.cwd(), ".pglite-data");
    if (dataDir !== ":memory:") {
      fs.mkdirSync(path.dirname(dataDir), { recursive: true });
    }
    cachedPglite = dataDir === ":memory:" ? new PGlite() : new PGlite(dataDir);
    await cachedPglite.waitReady;
    cachedDb = drizzlePglite(cachedPglite, { schema });
    cachedRawExec = async (sql: string) => {
      await cachedPglite!.exec(sql);
    };
  }

  if (options?.runMigrations !== false) {
    await runMigrations(cachedRawExec);
  }

  return { db: cachedDb, execSql: cachedRawExec };
}

export async function runMigrations(execSql: (sql: string) => Promise<void>): Promise<void> {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(__dirname, "../../../../database/migrations"),
    path.resolve(process.cwd(), "database/migrations"),
    path.resolve(process.cwd(), "../../database/migrations"),
  ];
  const migrationsDir = candidates.find((p) => fs.existsSync(p));
  if (!migrationsDir) {
    throw new Error(`Could not locate database/migrations in: ${candidates.join(", ")}`);
  }
  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();
  for (const file of files) {
    const migrationSql = fs.readFileSync(path.join(migrationsDir, file), "utf8");
    await execSql(migrationSql);
  }
}

/**
 * Executes a callback inside a PostgreSQL transaction with transaction-local
 * `app.current_org_id` set via `set_config(..., true)` (equivalent to SET LOCAL).
 * Prevents connection-pool context leakage between tenants and activates RLS.
 */
export async function withTenantTx<T>(
  db: VibeShieldDb,
  organizationId: string,
  fn: (tx: VibeShieldDb) => Promise<T>
): Promise<T> {
  if (!organizationId || !/^[a-zA-Z0-9_-]{3,80}$/.test(organizationId)) {
    throw new Error("Invalid organizationId for tenant transaction");
  }
  return (db as NodePgDatabase<typeof schema>).transaction(async (tx) => {
    await tx.execute(sql`SELECT set_config('app.current_org_id', ${organizationId}, true)`);
    return fn(tx as unknown as VibeShieldDb);
  });
}

export async function closeDatabase(): Promise<void> {
  if (cachedPool) {
    await cachedPool.end();
    cachedPool = null;
  }
  if (cachedPglite) {
    await cachedPglite.close();
    cachedPglite = null;
  }
  cachedDb = null;
  cachedRawExec = null;
}

export { schema };
