import { createHmac, randomBytes, timingSafeEqual } from "crypto";
import * as db from "./database";

export type InviteRole = "editor" | "viewer";
export interface InvitePayload { r: string; role: InviteRole; exp: number; e: number; n: string }

export const INVITE_MAX_HOURS = 24 * 30;
export const INVITE_COOKIE_PREFIX = "room_invite_";

let cachedKey: Buffer | null = null;

function signingKey(): Buffer {
  if (cachedKey) return cachedKey;
  let hex = db.getSetting("inviteSigningKey");
  if (!hex || !/^[0-9a-f]{64}$/.test(hex)) {
    hex = randomBytes(32).toString("hex");
    db.setSetting("inviteSigningKey", hex);
  }
  cachedKey = Buffer.from(hex, "hex");
  return cachedKey;
}

export function roomInviteEpoch(roomId: string): number {
  const v = parseInt(db.getSetting(`room:inviteEpoch:${roomId}`) || "0", 10);
  return Number.isFinite(v) ? v : 0;
}

export function revokeRoomInvites(roomId: string): number {
  const next = roomInviteEpoch(roomId) + 1;
  db.setSetting(`room:inviteEpoch:${roomId}`, String(next));
  return next;
}

function b64url(buf: Buffer): string {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function mac(body: string): string {
  return b64url(createHmac("sha256", signingKey()).update(body).digest());
}

export function createInviteToken(roomId: string, role: InviteRole, hours: number, now = Date.now()): string {
  const h = Math.max(1, Math.min(INVITE_MAX_HOURS, Math.floor(hours) || 24));
  const payload: InvitePayload = { r: roomId, role, exp: now + h * 3600000, e: roomInviteEpoch(roomId), n: b64url(randomBytes(6)) };
  const body = b64url(Buffer.from(JSON.stringify(payload)));
  return `${body}.${mac(body)}`;
}

export function verifyInviteToken(token: unknown, roomId: string, now = Date.now()): InvitePayload | null {
  if (typeof token !== "string" || token.length > 512) return null;
  const dot = token.indexOf(".");
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  const want = mac(body);
  if (sig.length !== want.length || !timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  let p: InvitePayload;
  try { p = JSON.parse(Buffer.from(body.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8")); } catch { return null; }
  if (!p || p.r !== roomId) return null;
  if (p.role !== "editor" && p.role !== "viewer") return null;
  if (typeof p.exp !== "number" || p.exp < now) return null;
  if (p.e !== roomInviteEpoch(roomId)) return null;
  return p;
}

export function inviteCookieName(roomId: string): string {
  return INVITE_COOKIE_PREFIX + roomId.replace(/-/g, "");
}

export function inviteRoleFromCookies(cookieHeader: string | null, roomId: string): InviteRole | undefined {
  if (!cookieHeader) return undefined;
  const name = inviteCookieName(roomId);
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    if (part.slice(0, eq).trim() !== name) continue;
    const p = verifyInviteToken(part.slice(eq + 1).trim(), roomId);
    return p ? p.role : undefined;
  }
  return undefined;
}
