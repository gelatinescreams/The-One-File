import "./boot";
import * as db from "./database";
import * as redis from "./redis";
import * as oidc from "./oidc";
import { APP_VERSION, PORT, ENV_ADMIN_PASSWORD, getSettings, isAdminConfigured, isInstanceLocked, isValidUUID, getExternalOrigin, MAX_ROOM_SIZE_MB_CEILING, getMaxRoomSizeBytes, isHttpsRequest } from "./config";
import { securityHeaders, aliasRequest, getClientIP, getTokenFromRequest, getUserTokenFromRequest, setServerRef } from "./security";
import { startTokenCleanupIntervals, stopTokenCleanupIntervals, validateInstanceTokenAsync, validateWsSessionToken, WS_PROTOCOL, WS_TOKEN_PROTOCOL_PREFIX } from "./tokens";
import { startRateLimitCleanupIntervals, stopRateLimitCleanupIntervals, checkWsConnectionLimit, noteWsSocketOpen } from "./rate-limit";
import { requestContext, requestIdFrom, loggerMode } from "./logger";
import { inviteRoleFromCookies } from "./invites";
import { envBool } from "./env";
import { announceSetupToken, bootstrapAdminFromEnv } from "./setup-token";
import * as metricsRoutes from "./routes/metrics";
import { startLoopLagMonitor, stopLoopLagMonitor, noteHttpRequest } from "./runtime-stats";
import { startAssetSweepInterval, stopAssetSweepInterval } from "./assets";
import { SCENE3D_CODE_TTL_DAYS } from "./scene3d";
import { loadRoom, restartBackupTimer, clearBackupTimer, clearUpdateTimer, deleteRoomData, scheduleDestruction, initializeTheOneFile, roomMeta, roomConnections, flushPendingRoomWrites } from "./rooms";
import { websocketHandlers, WS_IDLE_TIMEOUT_SECONDS } from "./websocket";

const CONFIGURED_ORIGINS = process.env.CORS_ORIGIN?.split(",").map(o => o.trim()).filter(Boolean) || null;

import * as setupRoutes from "./routes/setup";
import * as adminAuthRoutes from "./routes/admin-auth";
import * as adminRoomsRoutes from "./routes/admin-rooms";
import * as userAuthRoutes from "./routes/user-auth";
import * as adminUsersRoutes from "./routes/admin-users";
import * as adminAuthSettingsRoutes from "./routes/admin-auth-settings";
import * as instanceAccessRoutes from "./routes/instance-access";
import * as adminSettingsRoutes from "./routes/admin-settings";
import * as adminLogsRoutes from "./routes/admin-logs";
import * as adminBackupsRoutes from "./routes/admin-backups";
import * as adminApikeysRoutes from "./routes/admin-apikeys";
import * as roomRoutes from "./routes/room";
import * as networkRoutes from "./routes/network-routes";
import * as publicRoutes from "./routes/public";

async function handleRequest(req: Request, server: any): Promise<Response | undefined> {
  const url = new URL(req.url);
  const path = url.pathname;

  if (req.method === 'POST' || req.method === 'PUT') {
    const cl = parseInt(req.headers.get('content-length') || '0');
    let limit = 5 * 1024 * 1024;
    if (path === '/api/admin/upload-html') limit = 12 * 1024 * 1024;
    else if (path === '/api/room') limit = getMaxRoomSizeBytes() + 1024 * 1024;
    else if (/^\/api\/room\/[\w-]+\/asset$/.test(path)) limit = 13 * 1024 * 1024;
    if (cl > limit) {
      return new Response('Payload too large', { status: 413 });
    }
  }

  if (path.match(/^\/ws\/[\w-]+$/)) {
    const clientIp = getClientIP(req);
    if (!checkWsConnectionLimit(clientIp)) {
      return new Response("Too many WebSocket connections", { status: 429 });
    }

    const wsOrigin = req.headers.get("origin");
    if (wsOrigin && wsOrigin !== getExternalOrigin(req) && !(CONFIGURED_ORIGINS && CONFIGURED_ORIGINS.includes(wsOrigin))) {
      return new Response("Forbidden origin", { status: 403 });
    }

    const roomId = path.split("/")[2];
    if (!isValidUUID(roomId)) {
      return new Response("Invalid room ID", { status: 400 });
    }
    const room = loadRoom(roomId);
    if (!room) return new Response("Room not found", { status: 404 });

    if (ENV_ADMIN_PASSWORD || isInstanceLocked()) {
      const token = getTokenFromRequest(req);
      if (!token || !(await validateInstanceTokenAsync(token))) return new Response("Unauthorized", { status: 401 });
    }

    const authSettings = oidc.getAuthSettings();
    const roomGated = !!room.passwordHash || room.allowGuests === false || !authSettings.allowGuestRoomJoin;
    const requireWsToken = roomGated || authSettings.productionMode || envBool(process.env, "REQUIRE_WS_TOKEN", true);

    const offered = (req.headers.get("sec-websocket-protocol") || "").split(",").map(v => v.trim()).filter(Boolean);
    const tokenProto = offered.find(v => v.startsWith(WS_TOKEN_PROTOCOL_PREFIX));
    const upgradeHeaders: Record<string, string> = {};
    if (offered.includes(WS_PROTOCOL)) upgradeHeaders["Sec-WebSocket-Protocol"] = WS_PROTOCOL;
    let upgradeAuth: { valid: boolean; collabUserId?: string; inviteRole?: "editor" | "viewer" } | null = null;
    if (requireWsToken) {
      const wsToken = tokenProto ? tokenProto.slice(WS_TOKEN_PROTOCOL_PREFIX.length) : "";
      if (!wsToken) return new Response("Unauthorized", { status: 401 });
      upgradeAuth = await validateWsSessionToken(wsToken, roomId);
      if (!upgradeAuth.valid) return new Response("Unauthorized", { status: 401 });
      const preAuthed = server.upgrade(req, { headers: upgradeHeaders, data: { roomId, authenticated: true, verifiedUserId: upgradeAuth.collabUserId, inviteRole: upgradeAuth.inviteRole, clientIp } });
      if (preAuthed) { noteWsSocketOpen(clientIp); return undefined; }
      return new Response("WebSocket upgrade failed", { status: 400 });
    }

    let sessionUserId: string | undefined;
    if (!requireWsToken) {
      try {
        const userToken = getUserTokenFromRequest(req);
        if (userToken) {
          const sessionUser = await oidc.validateUserSessionToken(userToken);
          if (sessionUser) sessionUserId = sessionUser.id;
        }
      } catch {  }
    }

    const inviteRole = requireWsToken ? undefined : inviteRoleFromCookies(req.headers.get("cookie"), roomId);
    const assignedUserId = !requireWsToken && !sessionUserId ? crypto.randomUUID() : undefined;
    const upgraded = server.upgrade(req, { headers: upgradeHeaders, data: { roomId, authenticated: !requireWsToken, sessionUserId, assignedUserId, inviteRole, clientIp } });
    if (upgraded) { noteWsSocketOpen(clientIp); return undefined; }
    return new Response("WebSocket upgrade failed", { status: 400 });
  }

  const requestOrigin = req.headers.get("origin") || new URL(req.url).origin;

  let allowedOrigin: string;
  if (CONFIGURED_ORIGINS && CONFIGURED_ORIGINS.length > 0) {
    allowedOrigin = CONFIGURED_ORIGINS.includes(requestOrigin) ? requestOrigin : CONFIGURED_ORIGINS[0];
  } else {
    allowedOrigin = new URL(req.url).origin;
  }

  const corsHeaders = {
    "Access-Control-Allow-Origin": allowedOrigin,
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, x-csrf-token",
    "Access-Control-Allow-Credentials": "true",
    ...securityHeaders
  };

  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders });

  let response: Response | null;

  response = await metricsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await setupRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminAuthRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminRoomsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await userAuthRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminUsersRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminAuthSettingsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await instanceAccessRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminSettingsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminLogsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminBackupsRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await adminApikeysRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await roomRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await networkRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  response = await publicRoutes.handle(req, path, url, corsHeaders);
  if (response) return response;

  if (path.startsWith("/api/")) return Response.json({ error: "Not found" }, { status: 404, headers: { ...corsHeaders, ...securityHeaders } });
  return new Response("Not found", { status: 404, headers: { "Content-Type": "text/plain; charset=utf-8", ...securityHeaders } });
}

const server = Bun.serve({
  port: PORT,
  async fetch(req, server) {
    noteHttpRequest();
    const start = performance.now();
    const requestId = requestIdFrom(req);
    return requestContext.run({ requestId }, async () => {
      let response: Response | undefined;
      const isHead = req.method === "HEAD";
      let routed = req;
      if (isHead) {
        routed = new Request(req.url, { method: "GET", headers: req.headers });
        aliasRequest(routed, req);
      }
      try {
        response = await handleRequest(routed, server);
        if (isHead && response) {
          const headers = new Headers(response.headers);
          if (!headers.has("content-length") && response.body) {
            try { headers.set("content-length", String((await response.clone().arrayBuffer()).byteLength)); } catch {  }
          }
          response = new Response(null, { status: response.status, statusText: response.statusText, headers });
        }
      } catch (e: any) {
        console.error(`[HTTP] ${req.method} ${new URL(req.url).pathname} failed rid=${requestId.slice(0, 8)}:`, e?.stack || e?.message || e);
        response = Response.json({ error: "Internal server error", requestId }, { status: 500, headers: { ...securityHeaders } });
      }
      if (response) {
        const path = new URL(req.url).pathname;
        try { response.headers.set("X-Request-Id", requestId); } catch {  }
        if (response.status !== 101 && !response.headers.has("Strict-Transport-Security") && isHttpsRequest(req)) {
          try { response.headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"); } catch {  }
        }
        if (path !== '/api/health' && path !== '/metrics' && !path.startsWith('/ws/')) {
          const ms = (performance.now() - start).toFixed(1);
          if (loggerMode() === "json") console.log(`[HTTP] ${req.method} ${path} ${response.status} ${ms}ms`);
          else console.log(`[HTTP] ${req.method} ${path} ${response.status} ${ms}ms rid=${requestId.slice(0, 8)}`);
        }
      }
      return response;
    });
  },
  websocket: {
    perMessageDeflate: true,
    maxPayloadLength: (MAX_ROOM_SIZE_MB_CEILING + 1) * 1024 * 1024,
    idleTimeout: WS_IDLE_TIMEOUT_SECONDS,
    ...websocketHandlers,
    message(ws: any, message: any) {
      return Promise.resolve()
        .then(() => websocketHandlers.message(ws, message))
        .catch((e: any) => { console.error("[WS] message handler failed:", e?.stack || e?.message || e); });
    }
  }
});

setServerRef(server);

const migrationResult = db.migrateFromFlatFiles();
if (migrationResult.rooms > 0 || migrationResult.settings || migrationResult.admin) {
  console.log(`[Migration] Migrated: ${migrationResult.rooms} rooms, settings: ${migrationResult.settings}, admin: ${migrationResult.admin}`);
}

redis.connectRedis().then(connected => {
  if (connected) console.log("[Redis] Connected successfully");
  else console.log("[Redis] Not available, using in-memory fallback");
});

await bootstrapAdminFromEnv();
announceSetupToken();

restartBackupTimer();
db.initializeDefaultEmailTemplates();
db.verifyAllAdminEmails();
await initializeTheOneFile();

startTokenCleanupIntervals();
startRateLimitCleanupIntervals();
startAssetSweepInterval();

function pruneOldLogs(): void {
  try {
    const days = getSettings().logRetentionDays;
    if (!(typeof days === "number" && days > 0)) return;
    const pruned = db.pruneLogsOlderThan(new Date(Date.now() - days * 86400000).toISOString());
    if (pruned > 0) console.log(`[Logs] Pruned ${pruned} log entries older than ${days} days`);
  } catch (e: any) { console.error("[Logs] prune failed:", e?.message); }
}

export const SCENE_CODE_PRUNE_INTERVAL_MS = 24 * 60 * 60 * 1000;
let sceneCodePruneTimer: ReturnType<typeof setInterval> | null = setInterval(() => {
  try {
    const pruned = db.pruneOrphanSceneCodes(SCENE3D_CODE_TTL_DAYS);
    if (pruned > 0) console.log(`[Scene3D] Pruned ${pruned} orphaned portable 3D scene code(s)`);
  } catch (e: any) { console.error("[Scene3D] prune failed:", e?.message); }
  pruneOldLogs();
}, SCENE_CODE_PRUNE_INTERVAL_MS);
pruneOldLogs();
if (typeof (sceneCodePruneTimer as any).unref === 'function') (sceneCodePruneTimer as any).unref();
if (!(SCENE3D_CODE_TTL_DAYS > 0)) console.log(`Portable 3D scene code GC: Disabled (SCENE3D_CODE_TTL_DAYS=0)`);

const settings = getSettings();
console.log(`TheOneFile Verse v${APP_VERSION} | http://localhost:${PORT}`);
if (ENV_ADMIN_PASSWORD) console.log(`Instance password lock: ENV (ADMIN_PASSWORD is set without ADMIN_EMAIL, so it locks the whole instance. Set ADMIN_EMAIL too to use it as the admin account password instead)`);
else if (isInstanceLocked()) console.log(`Instance password lock: Settings`);
if (settings.skipUpdates) console.log(`Auto updates: Disabled`);
else if (settings.updateIntervalHours > 0) console.log(`Auto updates: Every ${settings.updateIntervalHours}h`);
if (settings.backupEnabled) console.log(`Auto backups: Every ${settings.backupIntervalHours}h, keep ${settings.backupRetentionCount}`);
console.log(`Admin: ${isAdminConfigured() ? 'Configured' : 'Not set up'} | Rooms: ${db.countRooms()}`);

const allRooms = db.listRooms();
for (const room of allRooms) {
  if (room.destruct.mode === "time") {
    const elapsed = Date.now() - new Date(room.lastActivity).getTime();
    const remaining = room.destruct.value - elapsed;
    if (remaining <= 0) deleteRoomData(room.id);
    else scheduleDestruction(room.id, remaining);
  } else if (room.destruct.mode === "empty") {
    if (!roomMeta.has(room.id)) roomMeta.set(room.id, { connectedUsers: 0, ownerWasLast: !room.ownerUserId });
  }
}

let shuttingDown = false;

const SHUTDOWN_DRAIN_MS = 8000;

async function shutdown(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log("[Shutdown] Shutting down...");
  const hardStop = setTimeout(() => process.exit(exitCode), SHUTDOWN_DRAIN_MS + 3000);
  (hardStop as any).unref?.();
  try {
    let closed = 0;
    for (const [, connections] of roomConnections) {
      for (const ws of [...connections]) {
        try { ws.close(1001, "Server shutting down"); closed++; } catch {  }
      }
    }
    if (closed > 0) console.log(`[Shutdown] Closed ${closed} room socket(s)`);
  } catch (e: any) { console.error("[Shutdown] socket close failed:", e?.message); }
  try {
    const drained = Promise.resolve(server.stop(false) as any);
    const timedOut = await Promise.race([drained.then(() => false), new Promise<boolean>((r) => setTimeout(() => r(true), SHUTDOWN_DRAIN_MS))]);
    if (timedOut) console.log("[Shutdown] Requests still running after the drain window, stopping anyway");
  } catch (e: any) { console.error("[Shutdown] server.stop failed:", e?.message); }
  try { flushPendingRoomWrites(); } catch (e: any) { console.error("[Shutdown] flush failed:", e?.message); }
  stopLoopLagMonitor();
  clearUpdateTimer();
  clearBackupTimer();
  stopAssetSweepInterval();
  stopTokenCleanupIntervals();
  stopRateLimitCleanupIntervals();
  oidc.stopOidcCleanupInterval();
  if (sceneCodePruneTimer) { clearInterval(sceneCodePruneTimer); sceneCodePruneTimer = null; }
  try { await Promise.race([Promise.resolve(redis.disconnectRedis() as any), new Promise((r) => setTimeout(r, 2000))]); } catch {  }
  db.closeDatabase();
  process.exit(exitCode);
}
startLoopLagMonitor();
process.on("SIGTERM", () => { void shutdown(0); });
process.on("SIGINT", () => { void shutdown(0); });
process.on("uncaughtException", (err) => {
  console.error("[Fatal]", err);
  void shutdown(1);
});
let unhandledRejectionCount = 0;
export function getUnhandledRejectionCount(): number { return unhandledRejectionCount; }
process.on("unhandledRejection", (err: any) => {
  unhandledRejectionCount++;
  const detail = err instanceof Error
    ? (err.stack || `${err.name}: ${err.message}`)
    : (() => { try { return JSON.stringify(err); } catch { return String(err); } })();
  console.error(`[UnhandledRejection] #${unhandledRejectionCount} ${detail}`);
});
