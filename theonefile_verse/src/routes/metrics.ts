import { runtimeStats } from "../runtime-stats";
import { timingSafeEqual } from "crypto";
import * as db from "../database";
import * as redis from "../redis";
import { APP_VERSION, REDIS_FANOUT } from "../config";
import { validateAdminOrApiKey } from "../security";
import { roomConnections, roomUsers, pendingRoomWriteCount } from "../rooms";
import { fanoutStats, fanoutSubscriptionCount } from "../websocket";
import { wsLiveSocketCount } from "../rate-limit";

function bearer(req: Request): string | null {
  const h = req.headers.get("authorization") || "";
  return h.startsWith("Bearer ") ? h.slice(7).trim() : null;
}

export function metricsTokenMatches(req: Request, expected = process.env.METRICS_TOKEN || ""): boolean {
  if (!expected) return false;
  const got = bearer(req);
  if (!got) return false;
  const a = Buffer.from(got);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function isOperator(req: Request): Promise<boolean> {
  if (metricsTokenMatches(req)) return true;
  try {
    const { user, apiKey } = await validateAdminOrApiKey(req, "read");
    return !!(user || apiKey);
  } catch { return false; }
}

export function socketStats(): { sockets: number; rooms: number; users: number; bufferedTotal: number; bufferedMax: number } {
  let sockets = 0, bufferedTotal = 0, bufferedMax = 0, users = 0;
  for (const [, set] of roomConnections) {
    for (const ws of set) {
      sockets++;
      let b = 0;
      try { b = typeof ws.getBufferedAmount === "function" ? ws.getBufferedAmount() : 0; } catch { b = 0; }
      bufferedTotal += b;
      if (b > bufferedMax) bufferedMax = b;
    }
  }
  for (const [, m] of roomUsers) users += m.size;
  return { sockets, rooms: roomConnections.size, users, bufferedTotal, bufferedMax };
}

export function renderMetrics(): string {
  const s = socketStats();
  let roomsTotal = 0;
  try { roomsTotal = db.countRooms(); } catch { roomsTotal = 0; }
  const mem = process.memoryUsage();
  const lines: string[] = [];
  const metric = (name: string, type: "gauge" | "counter", help: string, value: number, labels = "") => {
    lines.push(`# HELP ${name} ${help}`);
    lines.push(`# TYPE ${name} ${type}`);
    lines.push(`${name}${labels} ${Number.isFinite(value) ? value : 0}`);
  };
  metric("verse_info", "gauge", "Build information.", 1, `{version="${APP_VERSION}"}`);
  metric("verse_uptime_seconds", "gauge", "Process uptime in seconds.", Math.floor(process.uptime()));
  metric("verse_ws_sockets", "gauge", "Open room WebSocket connections attached to rooms.", s.sockets);
  metric("verse_ws_sockets_by_ip_tracked", "gauge", "Live sockets counted by the per IP cap.", wsLiveSocketCount());
  metric("verse_ws_users", "gauge", "Distinct joined users across active rooms.", s.users);
  metric("verse_rooms_active", "gauge", "Rooms with at least one open connection.", s.rooms);
  metric("verse_rooms_total", "gauge", "Rooms stored in the database.", roomsTotal);
  metric("verse_ws_buffered_bytes_total", "gauge", "Bytes queued in WebSocket send buffers (local fanout lag).", s.bufferedTotal);
  metric("verse_ws_buffered_bytes_max", "gauge", "Largest single socket send buffer in bytes.", s.bufferedMax);
  metric("verse_fanout_enabled", "gauge", "1 when Redis cross instance fanout is on.", REDIS_FANOUT ? 1 : 0);
  metric("verse_fanout_subscriptions", "gauge", "Rooms subscribed for cross instance fanout.", fanoutSubscriptionCount());
  metric("verse_fanout_published_total", "counter", "Fanout messages published.", fanoutStats.published);
  metric("verse_fanout_failed_total", "counter", "Fanout publishes that failed.", fanoutStats.failed);
  metric("verse_fanout_in_flight", "gauge", "Fanout publishes not yet acknowledged.", fanoutStats.inFlight);
  metric("verse_fanout_publish_latency_ms", "gauge", "Latency of the last fanout publish in milliseconds.", Math.round(fanoutStats.lastLatencyMs * 100) / 100);
  metric("verse_fanout_publish_latency_max_ms", "gauge", "Largest fanout publish latency seen in milliseconds.", Math.round(fanoutStats.maxLatencyMs * 100) / 100);
  metric("verse_room_write_queue", "gauge", "Room topology writes waiting in the debounce queue.", pendingRoomWriteCount());
  metric("verse_redis_connected", "gauge", "1 when Redis is connected.", redis.isRedisConnected() ? 1 : 0);
  metric("verse_process_resident_memory_bytes", "gauge", "Resident memory in bytes.", mem.rss);
  metric("verse_process_heap_used_bytes", "gauge", "JavaScript heap in use in bytes.", mem.heapUsed);
  const r2 = (v: number) => Math.round(v * 100) / 100;
  metric("verse_event_loop_lag_ms", "gauge", "Event loop delay at the last sample in milliseconds.", r2(runtimeStats.loopLagMs));
  metric("verse_event_loop_lag_max_ms", "gauge", "Largest event loop delay over the last minute in milliseconds.", r2(runtimeStats.loopLagMaxMs));
  metric("verse_http_requests_total", "counter", "HTTP requests handled.", runtimeStats.httpRequests);
  metric("verse_ws_state_messages_total", "counter", "Room state messages processed.", runtimeStats.stateMessages);
  metric("verse_ws_state_last_ms", "gauge", "Time spent on the last room state message in milliseconds.", r2(runtimeStats.stateLastMs));
  metric("verse_ws_state_max_ms", "gauge", "Longest room state message since start in milliseconds.", r2(runtimeStats.stateMaxMs));
  return lines.join("\n") + "\n";
}

export async function handle(req: Request, path: string, _url: URL, corsHeaders: Record<string, string>): Promise<Response | null> {
  if (path === "/metrics" && req.method === "GET") {
    if (!(await isOperator(req))) {
      return new Response("Unauthorized\n", { status: 401, headers: { ...corsHeaders, "Content-Type": "text/plain; charset=utf-8", "WWW-Authenticate": "Bearer" } });
    }
    return new Response(renderMetrics(), { headers: { ...corsHeaders, "Content-Type": "text/plain; version=0.0.4; charset=utf-8" } });
  }

  if (path === "/api/health" && req.method === "GET") {
    let dbOk = false;
    try { dbOk = db.healthCheck(); } catch {}
    const status = dbOk ? "ok" : "degraded";
    if (!(await isOperator(req))) {
      return Response.json({ status }, { status: dbOk ? 200 : 503, headers: corsHeaders });
    }
    let redisOk = false;
    try { redisOk = await redis.ping(); } catch {}
    return Response.json({
      status,
      version: APP_VERSION,
      uptime: Math.floor(process.uptime()),
      components: { database: dbOk ? "ok" : "error", redis: redisOk ? "ok" : "unavailable" },
      cluster: { redisConnected: redis.isRedisConnected(), fanout: REDIS_FANOUT, instanceId: redis.INSTANCE_ID },
      rooms: db.countRooms(),
      schemaVersion: db.schemaVersion()
    }, { status: dbOk ? 200 : 503, headers: corsHeaders });
  }
  return null;
}
