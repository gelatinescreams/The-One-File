import { validateEnv, logFormatFor } from "./env";
import { installLogger } from "./logger";

installLogger(logFormatFor(process.env));

const envErrors = validateEnv(process.env);
if (envErrors.length > 0) {
  console.error("[Config] The server cannot start because of invalid environment settings:");
  for (const e of envErrors) console.error(`[Config] ${e}`);
  process.exit(1);
}
