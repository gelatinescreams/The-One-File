import { AsyncLocalStorage } from "async_hooks";
import { format } from "util";

export const requestContext = new AsyncLocalStorage<{ requestId: string }>();

export function currentRequestId(): string | undefined {
  return requestContext.getStore()?.requestId;
}

const REQUEST_ID_RE = /^[A-Za-z0-9._-]{8,128}$/;

export function requestIdFrom(req: Request): string {
  const incoming = req.headers.get("x-request-id");
  if (incoming && REQUEST_ID_RE.test(incoming)) return incoming;
  return crypto.randomUUID();
}

type Level = "debug" | "info" | "warn" | "error";

export function formatJsonLine(level: Level, args: unknown[], requestId?: string, now = new Date()): string {
  let msg = format(...(args as [any, ...any[]]));
  let tag: string | undefined;
  const m = msg.match(/^\[([A-Za-z0-9 _./-]{1,40})\]\s?/);
  if (m) { tag = m[1]; msg = msg.slice(m[0].length); }
  const line: Record<string, unknown> = { ts: now.toISOString(), level };
  if (tag) line.tag = tag;
  line.msg = msg;
  if (requestId) line.requestId = requestId;
  return JSON.stringify(line);
}

let installed: "json" | "text" | null = null;

export function installLogger(mode: "json" | "text"): void {
  if (installed) return;
  installed = mode;
  if (mode !== "json") return;
  const out = (level: Level, stream: NodeJS.WriteStream) => (...args: unknown[]) => {
    try { stream.write(formatJsonLine(level, args, currentRequestId()) + "\n"); } catch {  }
  };
  console.log = out("info", process.stdout);
  console.info = out("info", process.stdout);
  console.debug = out("debug", process.stdout);
  console.warn = out("warn", process.stderr);
  console.error = out("error", process.stderr);
}

export function loggerMode(): "json" | "text" | null {
  return installed;
}
