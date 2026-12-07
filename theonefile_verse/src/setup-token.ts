import { randomBytes, timingSafeEqual } from "crypto";
import * as db from "./database";
import * as auth from "./auth";
import { ENV_ADMIN_EMAIL, ENV_BOOTSTRAP_PASSWORD, hasAdminUser, isAdminConfigured } from "./config";

let setupToken: string | null = null;

export function generateSetupToken(): string {
  setupToken = randomBytes(18).toString("base64").replace(/\+/g, "A").replace(/\//g, "B");
  return setupToken;
}

export function currentSetupToken(): string | null {
  return setupToken;
}

export function clearSetupToken(): void {
  setupToken = null;
}

export function checkSetupToken(candidate: unknown): boolean {
  if (!setupToken || typeof candidate !== "string") return false;
  const a = Buffer.from(candidate.trim());
  const b = Buffer.from(setupToken);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function bootstrapAdminFromEnv(): Promise<"created" | "promoted" | "exists" | "skipped" | "failed"> {
  if (!ENV_ADMIN_EMAIL || !ENV_BOOTSTRAP_PASSWORD) return "skipped";
  if (hasAdminUser()) return "exists";
  const existing = db.getUserByEmail(ENV_ADMIN_EMAIL.toLowerCase());
  if (existing) {
    existing.role = "admin";
    existing.isActive = true;
    existing.emailVerified = true;
    db.updateUser(existing);
    console.log(`[Setup] Promoted existing account ${ENV_ADMIN_EMAIL} to admin from ADMIN_EMAIL`);
    return "promoted";
  }
  const result = await auth.registerUser(ENV_ADMIN_EMAIL, ENV_BOOTSTRAP_PASSWORD, ENV_ADMIN_EMAIL.split("@")[0], undefined, null, { bypassRegistrationGate: true });
  if (!result.success || !result.userId) {
    console.error(`[Setup] Could not create the admin from ADMIN_EMAIL: ${result.error || "unknown error"}`);
    return "failed";
  }
  const user = db.getUserById(result.userId);
  if (user) {
    user.role = "admin";
    user.isActive = true;
    user.emailVerified = true;
    db.updateUser(user);
    db.setPendingApproval(user.id, false);
  }
  console.log(`[Setup] Created admin account ${ENV_ADMIN_EMAIL} from ADMIN_EMAIL`);
  return "created";
}

export function announceSetupToken(): void {
  if (isAdminConfigured()) { clearSetupToken(); return; }
  const token = generateSetupToken();
  console.log("[Setup] No admin account exists yet. Open the server in a browser and enter this one time setup token:");
  console.log(`[Setup] SETUP TOKEN: ${token}`);
  console.log("[Setup] The token changes on every restart until setup is complete. Or set ADMIN_EMAIL and ADMIN_PASSWORD to create the admin at boot.");
}
