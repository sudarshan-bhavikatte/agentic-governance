import { loadConfigFromEnv } from "./config.js";
import { startGateway } from "./proxy.js";

async function main(): Promise<void> {
  const config = loadConfigFromEnv();
  const gateway = await startGateway(config);
  let closing = false;

  const shutdown = async () => {
    if (closing) return;
    closing = true;
    await gateway.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown());
  process.on("SIGTERM", () => void shutdown());
}

main().catch((err) => {
  console.error("gateway fatal error:", err);
  process.exit(1);
});
