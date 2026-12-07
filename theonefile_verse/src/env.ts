export type EnvMap = Record<string, string | undefined>;

const TRUE_WORDS = new Set(["true", "1", "yes", "on"]);
const FALSE_WORDS = new Set(["false", "0", "no", "off"]);
const OFF_WORDS = new Set(["0", "off", "false", "disabled", "never"]);

function present(env: EnvMap, name: string): string | null {
  const v = env[name];
  if (v === undefined) return null;
  const t = v.trim();
  return t === "" ? null : t;
}

export function envBool(env: EnvMap, name: string, fallback: boolean): boolean {
  const v = present(env, name);
  if (v === null) return fallback;
  const l = v.toLowerCase();
  if (TRUE_WORDS.has(l)) return true;
  if (FALSE_WORDS.has(l)) return false;
  return fallback;
}

export function envInt(env: EnvMap, name: string, fallback: number): number {
  const v = present(env, name);
  if (v === null || !/^-?\d+$/.test(v)) return fallback;
  return parseInt(v, 10);
}

export function envList(env: EnvMap, name: string): string[] {
  const v = present(env, name);
  if (v === null) return [];
  return v.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
}

interface IntRule { kind: "int"; min?: number; max?: number; allowOff?: boolean }
interface BoolRule { kind: "bool" }
interface UrlRule { kind: "url"; schemes: string[]; list?: boolean; originOnly?: boolean }
interface EnumRule { kind: "enum"; values: string[] }
interface StrRule { kind: "str"; minLength?: number; pattern?: RegExp; hint?: string }
interface IpListRule { kind: "iplist" }
interface ImgHostsRule { kind: "imghosts" }
type Rule = IntRule | BoolRule | UrlRule | EnumRule | StrRule | IpListRule | ImgHostsRule;

export const ENV_RULES: Record<string, Rule> = {
  PORT: { kind: "int", min: 1, max: 65535 },
  UPDATE_INTERVAL: { kind: "int", min: 0, max: 168 },
  SKIP_UPDATE: { kind: "bool" },
  REDIS_FANOUT: { kind: "bool" },
  REQUIRE_WS_TOKEN: { kind: "bool" },
  SMTP_DEBUG: { kind: "bool" },
  SMTP_ALLOW_LOOPBACK: { kind: "bool" },
  DEBUG_OIDC: { kind: "bool" },
  TRUSTED_PROXY_COUNT: { kind: "int", min: 0, max: 10 },
  TRUSTED_PROXIES: { kind: "iplist" },
  PUBLIC_URL: { kind: "url", schemes: ["http:", "https:"], originOnly: true },
  REDIS_URL: { kind: "url", schemes: ["redis:", "rediss:"] },
  CORS_ORIGIN: { kind: "url", schemes: ["http:", "https:"], list: true, originOnly: true },
  WS_IDLE_TIMEOUT: { kind: "int", min: 1, max: 3600 },
  MAX_ROOM_CONNECTIONS: { kind: "int", min: 0, max: 100000 },
  OIDC_CLOCK_SKEW_SECONDS: { kind: "int", min: 0, max: 3600 },
  SCENE3D_CODE_TTL_DAYS: { kind: "int", min: 0, max: 36500, allowOff: true },
  ENCRYPTION_KEY: { kind: "str", minLength: 32, pattern: /^[0-9a-fA-F]+$/, hint: "a hex string of at least 32 characters (openssl rand -hex 32)" },
  ADMIN_EMAIL: { kind: "str", pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/, hint: "an email address" },
  BACKUP_KEY: { kind: "str", minLength: 16, hint: "at least 16 characters (openssl rand -hex 32)" },
  BACKUP_ENABLED: { kind: "bool" },
  BACKUP_INTERVAL_HOURS: { kind: "int", min: 1, max: 720 },
  BACKUP_RETENTION: { kind: "int", min: 1, max: 1000 },
  LOG_FORMAT: { kind: "enum", values: ["json", "text"] },
  METRICS_TOKEN: { kind: "str", minLength: 16, hint: "at least 16 characters (openssl rand -hex 32)" },
  CSP_IMG_HOSTS: { kind: "imghosts" },
  CSP_CONNECT_HOSTS: { kind: "imghosts" },
  CSP_STRICT_REMOTE: { kind: "bool" },
  WS_MAX_SOCKETS_PER_IP: { kind: "int", min: 1, max: 100000 },
  WS_CONNECTIONS_PER_HOUR: { kind: "int", min: 1, max: 1000000 },
  WS_BYTES_PER_SEC: { kind: "int", min: 1024, max: 1073741824 },
  WS_STATE_BYTES_PER_SEC: { kind: "int", min: 1024, max: 1073741824 },
  NODE_ENV: { kind: "enum", values: ["production", "development", "test"] },
};

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$/;
const HOST_SOURCE_RE = /^https:\/\/(\*\.)?[A-Za-z0-9.-]+(:\d{1,5})?$/;

function checkUrl(value: string, rule: UrlRule): string | null {
  let u: URL;
  try { u = new URL(value); } catch { return "is not a valid URL"; }
  if (!rule.schemes.includes(u.protocol)) return `must use ${rule.schemes.map(s => s.replace(":", "")).join(" or ")}`;
  if (rule.originOnly && (u.pathname !== "/" || u.search || u.hash)) return "must be an origin with no path, for example https://verse.example.com";
  return null;
}

export function validateEnv(env: EnvMap): string[] {
  const errors: string[] = [];
  for (const [name, rule] of Object.entries(ENV_RULES)) {
    const value = present(env, name);
    if (value === null) continue;
    const fail = (why: string) => errors.push(`${name}=${JSON.stringify(value.length > 80 ? value.slice(0, 80) + "..." : value)} ${why}`);
    switch (rule.kind) {
      case "int": {
        if (rule.allowOff && OFF_WORDS.has(value.toLowerCase())) break;
        if (!/^-?\d+$/.test(value)) { fail("must be a whole number"); break; }
        const n = parseInt(value, 10);
        if (rule.min !== undefined && n < rule.min) fail(`must be at least ${rule.min}`);
        else if (rule.max !== undefined && n > rule.max) fail(`must be at most ${rule.max}`);
        break;
      }
      case "bool": {
        const l = value.toLowerCase();
        if (!TRUE_WORDS.has(l) && !FALSE_WORDS.has(l)) fail("must be true or false");
        break;
      }
      case "url": {
        const items = rule.list ? value.split(",").map(s => s.trim()).filter(Boolean) : [value];
        for (const item of items) {
          const why = checkUrl(item, rule);
          if (why) { fail(rule.list ? `entry ${JSON.stringify(item)} ${why}` : why); break; }
        }
        break;
      }
      case "enum": {
        if (!rule.values.includes(value.toLowerCase())) fail(`must be one of: ${rule.values.join(", ")}`);
        break;
      }
      case "str": {
        if (rule.minLength && value.length < rule.minLength) { fail(`must be ${rule.hint || `at least ${rule.minLength} characters`}`); break; }
        if (rule.pattern && !rule.pattern.test(value)) fail(`must be ${rule.hint || "valid"}`);
        break;
      }
      case "iplist": {
        const bad = value.split(",").map(s => s.trim()).filter(Boolean).find(ip => !IP_RE.test(ip));
        if (bad) fail(`entry ${JSON.stringify(bad)} is not an IP address`);
        break;
      }
      case "imghosts": {
        const bad = envList(env, name).find(h => h !== "https:" && !HOST_SOURCE_RE.test(h));
        if (bad) fail(`entry ${JSON.stringify(bad)} must be https: or an https origin such as https://cdn.example.com`);
        break;
      }
    }
  }
  if (present(env, "ADMIN_EMAIL") && !present(env, "ADMIN_PASSWORD")) {
    errors.push("ADMIN_EMAIL is set but ADMIN_PASSWORD is empty; set both to create the first admin account");
  }
  const pw = present(env, "ADMIN_PASSWORD");
  if (present(env, "ADMIN_EMAIL") && pw && pw.length < 8) {
    errors.push("ADMIN_PASSWORD must be at least 8 characters when ADMIN_EMAIL is set");
  }
  if (envBool(env, "REDIS_FANOUT", false) && !present(env, "REDIS_URL")) {
    errors.push("REDIS_FANOUT=true needs REDIS_URL");
  }
  return errors;
}

export function isProductionEnv(env: EnvMap): boolean {
  return (present(env, "NODE_ENV") || "").toLowerCase() === "production";
}

export function logFormatFor(env: EnvMap): "json" | "text" {
  const v = (present(env, "LOG_FORMAT") || "").toLowerCase();
  if (v === "json" || v === "text") return v;
  return isProductionEnv(env) ? "json" : "text";
}

export const DEFAULT_IMG_HOSTS = ["https://cdn.jsdelivr.net", "https://raw.githubusercontent.com"];
export const DEFAULT_CONNECT_HOSTS = ["https://cdn.jsdelivr.net"];
export const OPEN_REMOTE_HOSTS = ["http:", "https:"];

function hostList(env: EnvMap, name: string): string[] {
  return envList(env, name).filter(h => h === "https:" || HOST_SOURCE_RE.test(h));
}

export function imgHostsFor(env: EnvMap): string[] {
  const list = hostList(env, "CSP_IMG_HOSTS");
  if (list.length) return list;
  return envBool(env, "CSP_STRICT_REMOTE", false) ? DEFAULT_IMG_HOSTS : OPEN_REMOTE_HOSTS;
}

export function connectHostsFor(env: EnvMap): string[] {
  const list = hostList(env, "CSP_CONNECT_HOSTS");
  if (list.length) return list;
  return envBool(env, "CSP_STRICT_REMOTE", false) ? DEFAULT_CONNECT_HOSTS : OPEN_REMOTE_HOSTS;
}
