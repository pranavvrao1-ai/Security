import { initDatabase, closeDatabase } from "./index.js";

async function main() {
  const migrationUrl = process.env.MIGRATION_DATABASE_URL || process.env.DATABASE_URL;
  await initDatabase({ databaseUrl: migrationUrl, runMigrations: true });
  console.log("VibeShield database migrations applied successfully.");
  await closeDatabase();
}

main().catch((err) => {
  console.error("Migration failed:", err);
  process.exit(1);
});
