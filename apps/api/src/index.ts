import { buildApp } from "./app.js";
import { getConfig } from "./lib/config.js";

async function start() {
  const cfg = getConfig();
  const { app } = await buildApp();
  await app.listen({ port: cfg.port, host: "0.0.0.0" });
  console.log(`VibeShield API listening on http://localhost:${cfg.port}`);
}

start().catch((err) => {
  console.error("Failed to start VibeShield API:", err);
  process.exit(1);
});
