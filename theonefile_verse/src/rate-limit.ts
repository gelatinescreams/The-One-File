import * as redis from "./redis";
import * as db from "./database";
import * as oidc from "./oidc";
import { type InstanceSettings } from "./config";
import { envInt } from "./env";

interface RateLimitEntry {
  count: number;
  resetAt: number;
}

const MAX_RATE_LIMIT_ENTRIES = 10000;

const IPV6_LIKE = /^[0-9a-fA-F:]+$/;

function expandIPv6(addr: string): string[] | null {
  if (!addr.includes(":") || !IPV6_LIKE.test(addr)) return null;
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...Array(fill).fill("0"), ...tail];
  if (groups.length !== 8) return null;
  return groups.map(g => (parseInt(g || "0", 16) || 0).toString(16));
}

export function rateLimitSubject(subject: string): string {
  const prefixed = subject.startsWith("ip:");
  const raw = prefixed ? subject.slice(3) : subject;
  const groups = expandIPv6(raw);
  if (!groups) return subject;
  const net = `${groups.slice(0, 4).join(":")}::/64`;
  return prefixed ? `ip:${net}` : net;
}
const rateLimitStore = new Map<string, RateLimitEntry>();

interface WsTokenBucket {
  tokens: number;
  lastRefill: number;
}

const WS_RATE_LIMITS = {
  state: { bucketSize: 10, refillRate: 2 },
  chat: { bucketSize: 5, refillRate: 1 },
  cursor: { bucketSize: 30, refillRate: 15 },
  typing: { bucketSize: 5, refillRate: 1 },
  presence: { bucketSize: 20, refillRate: 5 },
  furnOp: { bucketSize: 60, refillRate: 30 },
  frame: { bucketSize: 200, refillRate: 100 },
  default: { bucketSize: 20, refillRate: 5 }
};

export type WsRateBucket = keyof typeof WS_RATE_LIMITS;

export function wsRateLimitRetryAfterMs(messageType: string): number {
  const limits = WS_RATE_LIMITS[messageType as keyof typeof WS_RATE_LIMITS] || WS_RATE_LIMITS.default;
  return Math.max(1, Math.ceil(1000 / limits.refillRate));
}

const MAX_WS_RATE_LIMIT_BUCKETS = 50000;
const wsRateLimitBuckets = new Map<string, WsTokenBucket>();

export function checkWsRateLimit(connectionId: string, messageType: string): boolean {
  const limits = WS_RATE_LIMITS[messageType as keyof typeof WS_RATE_LIMITS] || WS_RATE_LIMITS.default;
  const key = `${connectionId}:${messageType}`;
  const now = Date.now();
  let bucket = wsRateLimitBuckets.get(key);
  if (!bucket) {
    bucket = { tokens: limits.bucketSize, lastRefill: now };
    wsRateLimitBuckets.set(key, bucket);
  }
  const elapsed = (now - bucket.lastRefill) / 1000;
  bucket.tokens = Math.min(limits.bucketSize, bucket.tokens + elapsed * limits.refillRate);
  bucket.lastRefill = now;
  if (bucket.tokens >= 1) {
    bucket.tokens -= 1;
    return true;
  }
  return false;
}

export async function checkRateLimit(ip: string, endpoint: string, settings: InstanceSettings, maxOverride?: number, windowOverride?: number): Promise<boolean> {
  if (!settings.rateLimitEnabled) return true;
  const key = `${rateLimitSubject(ip)}:${endpoint}`;
  const maxAttempts = maxOverride ?? settings.rateLimitMaxAttempts;
  const windowSeconds = windowOverride ?? settings.rateLimitWindow;
  if (redis.isRedisConnected()) {
    return await redis.checkRateLimitRedis(key, maxAttempts, windowSeconds);
  }
  if (rateLimitStore.size > MAX_RATE_LIMIT_ENTRIES) {
    const now = Date.now();
    for (const [k, v] of rateLimitStore.entries()) {
      if (now > v.resetAt) rateLimitStore.delete(k);
    }
    if (rateLimitStore.size > MAX_RATE_LIMIT_ENTRIES) {
      const entries = [...rateLimitStore.entries()].sort((a, b) => a[1].resetAt - b[1].resetAt);
      const toRemove = entries.length - Math.floor(MAX_RATE_LIMIT_ENTRIES * 0.75);
      for (let i = 0; i < toRemove; i++) rateLimitStore.delete(entries[i][0]);
    }
  }
  const now = Date.now();
  const entry = rateLimitStore.get(key);
  const window = windowSeconds * 1000;
  if (!entry || now > entry.resetAt) {
    rateLimitStore.set(key, { count: 1, resetAt: now + window });
    return true;
  }
  if (entry.count >= maxAttempts) {
    return false;
  }
  entry.count++;
  return true;
}

export async function checkEmailRateLimit(email: string, action: string, settings: InstanceSettings): Promise<boolean> {
  if (!settings.rateLimitEnabled) return true;
  const authSettings = oidc.getAuthSettings();
  const windowSeconds = authSettings.emailRateLimitWindowSeconds;
  const maxAttempts = authSettings.emailRateLimitMaxAttempts;
  const normalizedEmail = email.toLowerCase().trim();
  if (redis.isRedisConnected()) {
    const key = `email:${normalizedEmail}:${action}`;
    return await redis.checkRateLimitRedis(key, maxAttempts, windowSeconds);
  }
  const currentCount = db.countEmailRateLimitAttempts(normalizedEmail, action, windowSeconds);
  if (currentCount >= maxAttempts) {
    return false;
  }
  db.recordEmailRateLimit(normalizedEmail, action);
  return true;
}

interface ByteBucket { tokens: number; lastRefill: number }
const wsByteBuckets = new Map<string, ByteBucket>();

export const WS_BYTES_PER_SEC = envInt(process.env, "WS_BYTES_PER_SEC", 8 * 1024 * 1024);
export const WS_STATE_BYTES_PER_SEC = envInt(process.env, "WS_STATE_BYTES_PER_SEC", 2 * 1024 * 1024);

export function checkWsByteBudget(key: string, bytes: number, capacity: number, ratePerSec: number): boolean {
  if (bytes > capacity) return false;
  const now = Date.now();
  let b = wsByteBuckets.get(key);
  if (!b) { b = { tokens: capacity, lastRefill: now }; wsByteBuckets.set(key, b); }
  b.tokens = Math.min(capacity, b.tokens + ((now - b.lastRefill) / 1000) * ratePerSec);
  b.lastRefill = now;
  if (b.tokens >= bytes) { b.tokens -= bytes; return true; }
  return false;
}

export function forgetWsBudgets(key: string): void {
  wsByteBuckets.delete(key);
  wsByteBuckets.delete("frame:" + key);
  wsByteBuckets.delete("state:" + key);
  for (const k of [...wsRateLimitBuckets.keys()]) if (k.startsWith(key + ":")) wsRateLimitBuckets.delete(k);
}

const wsConnectionCounts = new Map<string, { count: number; resetAt: number }>();
export const MAX_WS_CONNECTIONS_PER_IP_PER_HOUR = envInt(process.env, "WS_CONNECTIONS_PER_HOUR", 600);
export const MAX_WS_LIVE_SOCKETS_PER_IP = envInt(process.env, "WS_MAX_SOCKETS_PER_IP", 30);
const WS_CONNECTION_WINDOW = 3600 * 1000;
const wsLiveSockets = new Map<string, number>();

export function wsLiveSocketCount(clientIp?: string): number {
  if (clientIp !== undefined) return wsLiveSockets.get(rateLimitSubject(clientIp)) || 0;
  let n = 0;
  for (const v of wsLiveSockets.values()) n += v;
  return n;
}

export function checkWsConnectionLimit(rawClientIp: string): boolean {
  const clientIp = rateLimitSubject(rawClientIp);
  const now = Date.now();
  if ((wsLiveSockets.get(clientIp) || 0) >= MAX_WS_LIVE_SOCKETS_PER_IP) return false;
  const wsEntry = wsConnectionCounts.get(clientIp);
  if (wsEntry && now < wsEntry.resetAt && wsEntry.count >= MAX_WS_CONNECTIONS_PER_IP_PER_HOUR) {
    return false;
  }
  if (!wsEntry || now > wsEntry.resetAt) {
    wsConnectionCounts.set(clientIp, { count: 1, resetAt: now + WS_CONNECTION_WINDOW });
  } else {
    wsEntry.count++;
  }
  return true;
}

export function noteWsSocketOpen(rawClientIp: string | undefined): void {
  if (!rawClientIp) return;
  const clientIp = rateLimitSubject(rawClientIp);
  wsLiveSockets.set(clientIp, (wsLiveSockets.get(clientIp) || 0) + 1);
}

export function noteWsSocketClose(rawClientIp: string | undefined): void {
  if (!rawClientIp) return;
  const clientIp = rateLimitSubject(rawClientIp);
  const n = (wsLiveSockets.get(clientIp) || 0) - 1;
  if (n > 0) wsLiveSockets.set(clientIp, n); else wsLiveSockets.delete(clientIp);
}

let wsBucketSweepTimer: ReturnType<typeof setInterval> | null = null;
let httpBucketSweepTimer: ReturnType<typeof setInterval> | null = null;
let wsConnCountSweepTimer: ReturnType<typeof setInterval> | null = null;

function unrefTimer(t: any): void {
  if (t && typeof t.unref === 'function') t.unref();
}

export function startRateLimitCleanupIntervals(): void {
  if (wsBucketSweepTimer || httpBucketSweepTimer || wsConnCountSweepTimer) return;
  wsBucketSweepTimer = setInterval(() => {
    const now = Date.now();
    const staleThreshold = 60 * 1000;
    for (const [key, bucket] of wsRateLimitBuckets.entries()) {
      if (now - bucket.lastRefill > staleThreshold) {
        wsRateLimitBuckets.delete(key);
      }
    }
    for (const [key, bucket] of wsByteBuckets.entries()) {
      if (now - bucket.lastRefill > staleThreshold) wsByteBuckets.delete(key);
    }
    if (wsRateLimitBuckets.size > MAX_WS_RATE_LIMIT_BUCKETS) {
      const entries = [...wsRateLimitBuckets.entries()].sort((a, b) => a[1].lastRefill - b[1].lastRefill);
      const toRemove = entries.length - Math.floor(MAX_WS_RATE_LIMIT_BUCKETS * 0.75);
      for (let i = 0; i < toRemove; i++) wsRateLimitBuckets.delete(entries[i][0]);
    }
  }, 30 * 1000);
  unrefTimer(wsBucketSweepTimer);

  httpBucketSweepTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of rateLimitStore.entries()) {
      if (now > entry.resetAt) {
        rateLimitStore.delete(key);
      }
    }
    db.cleanupEmailRateLimits(3600);
  }, 60 * 1000);
  unrefTimer(httpBucketSweepTimer);

  wsConnCountSweepTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of wsConnectionCounts.entries()) {
      if (now > entry.resetAt) wsConnectionCounts.delete(ip);
    }
  }, 5 * 60 * 1000);
  unrefTimer(wsConnCountSweepTimer);
}

export function stopRateLimitCleanupIntervals(): void {
  if (wsBucketSweepTimer) { clearInterval(wsBucketSweepTimer); wsBucketSweepTimer = null; }
  if (httpBucketSweepTimer) { clearInterval(httpBucketSweepTimer); httpBucketSweepTimer = null; }
  if (wsConnCountSweepTimer) { clearInterval(wsConnCountSweepTimer); wsConnCountSweepTimer = null; }
}

export function rateLimitCleanupIntervalCount(): number {
  return (wsBucketSweepTimer ? 1 : 0) + (httpBucketSweepTimer ? 1 : 0) + (wsConnCountSweepTimer ? 1 : 0);
}
