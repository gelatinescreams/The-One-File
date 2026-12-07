import * as redis from "./redis";
import * as db from "./database";
import { noteStateMessage } from "./runtime-stats";
import * as oidc from "./oidc";
import {
  roomConnections, roomUsers, roomMeta, roomUsedNames, roomChatHistory,
  loadRoom, scheduleDestruction, resetDestructionTimer,
  scheduleEmptyDestruction, cancelEmptyDestruction, scheduleIdleCleanup, cancelIdleCleanup,
  EMPTY_DESTRUCT_OWNERLESS_GRACE_MS,
  persistTopology, isRoomViewOnly, noteForeignPersist, presence, currentTopology,
  validateTopology, sanitizeTopologyStrings, storedRoomBytes, storageQuotaAllows, STORAGE_QUOTA_ERROR,
  getRoomDoc, setRoomDoc,
  type Room
} from "./rooms";
import { diffDoc, deepEqual } from "./state-delta";
import { validateWsSessionToken } from "./tokens";
import { mergeChangedOntoStored, validChangedKeys } from "./state-merge";
import { isSafeId, remapUnsafeId } from "./topology-shape";
import { checkWsRateLimit, wsRateLimitRetryAfterMs, checkWsByteBudget, forgetWsBudgets, noteWsSocketClose, WS_BYTES_PER_SEC, WS_STATE_BYTES_PER_SEC } from "./rate-limit";
import { getSettings, isValidUUID, getMaxRoomSizeBytes, getMaxGuestRoomSizeBytes, REDIS_FANOUT } from "./config";

export interface WsData {
  roomId?: string;
  connectionId?: string;
  userId?: string;
  verifiedUserId?: string;
  sessionUserId?: string;
  authenticated?: boolean;
  attached?: boolean;
  joined?: boolean;
  role?: RoomRole;
  identityCheckedAt?: number;
  assignedUserId?: string;
  inviteRole?: 'editor' | 'viewer';
  delta?: boolean;
  preAuthMessages?: number;
  clientIp?: string;
}

export const RESYNC_MIN_INTERVAL_MS = 5000;
export const RESYNC_MAX_BUFFERED_BYTES = 4 * 1024 * 1024;
const resyncState: WeakMap<object, { last: number; timer?: ReturnType<typeof setTimeout> }> = new WeakMap();

function sendResyncNow(ws: any): void {
  const data = ws.data as WsData;
  if (!data?.roomId || ws.readyState !== 1) return;
  const current = currentRoomDoc(data.roomId);
  ws.send(JSON.stringify({ type: 'state', state: current.doc, seq: current.seq }));
}

export function scheduleResync(ws: any, now = Date.now()): 'sent' | 'deferred' | 'coalesced' {
  let st = resyncState.get(ws);
  if (!st) { st = { last: 0 }; resyncState.set(ws, st); }
  if (st.timer) return 'coalesced';
  let buffered = 0;
  try { buffered = typeof ws.getBufferedAmount === 'function' ? ws.getBufferedAmount() : 0; } catch { buffered = 0; }
  const wait = Math.max(0, st.last + RESYNC_MIN_INTERVAL_MS - now);
  if (wait === 0 && buffered < RESYNC_MAX_BUFFERED_BYTES) {
    st.last = now;
    sendResyncNow(ws);
    return 'sent';
  }
  const entry = st;
  entry.timer = setTimeout(() => {
    entry.timer = undefined;
    entry.last = Date.now();
    try { sendResyncNow(ws); } catch {  }
  }, Math.max(wait, 1000));
  if (typeof (entry.timer as any).unref === 'function') (entry.timer as any).unref();
  return 'deferred';
}

export const PRE_AUTH_MAX_BYTES = 4096;
export const PRE_AUTH_MAX_MESSAGES = 4;

export const roomUserSockets: Map<string, Map<string, Set<any>>> = new Map();

function trackUserSocket(roomId: string, userId: string, ws: any): void {
  let byUser = roomUserSockets.get(roomId);
  if (!byUser) { byUser = new Map(); roomUserSockets.set(roomId, byUser); }
  let set = byUser.get(userId);
  if (!set) { set = new Set(); byUser.set(userId, set); }
  set.add(ws);
}

function untrackUserSocket(roomId: string, userId: string, ws: any): number {
  const byUser = roomUserSockets.get(roomId);
  const set = byUser?.get(userId);
  if (!byUser || !set) return 0;
  set.delete(ws);
  const left = set.size;
  if (left === 0) byUser.delete(userId);
  if (byUser.size === 0) roomUserSockets.delete(roomId);
  return left;
}

export function userSocketCount(roomId: string, userId: string): number {
  return roomUserSockets.get(roomId)?.get(userId)?.size || 0;
}


export const WS_IDLE_TIMEOUT_SECONDS = Math.min(255, Math.max(90,
  parseInt(process.env.WS_IDLE_TIMEOUT || '', 10) || 120));

export const WS_PING_INTERVAL_MS = Math.max(15000, Math.floor((WS_IDLE_TIMEOUT_SECONDS * 1000) / 2));

export const MAX_ROSTER_SNAPSHOT = 256;

export const MAX_CONNECTIONS_PER_ROOM = (() => {
  const raw = parseInt(process.env.MAX_ROOM_CONNECTIONS || '', 10);
  if (Number.isFinite(raw) && raw >= 0) return raw;
  return 64;
})();


export type RoomRole = 'owner' | 'admin' | 'editor' | 'viewer' | 'guest';

export function guestRoleFor(role: 'editor' | 'viewer' | undefined): RoomRole {
  return role === 'viewer' ? 'viewer' : 'guest';
}

export function resolveRoomRole(room: Room | null, verifiedUserId: string | undefined, inviteRole?: 'editor' | 'viewer'): RoomRole {
  const defaultRole: 'editor' | 'viewer' = room?.defaultRole === 'viewer' ? 'viewer' : 'editor';
  const fallback = inviteRole || defaultRole;
  if (!verifiedUserId) return guestRoleFor(fallback);
  let user: any = null;
  try { user = db.getUserById(verifiedUserId); } catch { user = null; }
  if (user && user.isActive === false) return guestRoleFor(defaultRole);
  if (room?.ownerUserId && verifiedUserId === room.ownerUserId) return 'owner';
  if (!user) return guestRoleFor(fallback);
  if (user.role === 'admin') return 'admin';
  let member: db.RoomMemberRole | null = null;
  if (room) { try { member = db.getRoomMemberRole(room.id, verifiedUserId); } catch { member = null; } }
  if (member) return member;
  return fallback;
}

export function canManageRoom(role: RoomRole | undefined): boolean {
  return role === 'owner' || role === 'admin';
}

export function remapChangedKey(key: string): string {
  const parts = key.split("\u001f");
  if (parts.length !== 3 || parts[0] === "__top" || parts[0] === "__tabs") return key;
  if (!isSafeId(parts[1])) parts[1] = remapUnsafeId(parts[1]);
  return parts.join("\u001f");
}

export const IDENTITY_RECHECK_MS = 15000;

function socketIdentity(data: WsData | undefined): string | undefined {
  return data?.verifiedUserId || data?.sessionUserId;
}

function sendPermissions(ws: any, roomId: string): void {
  const data = ws.data as WsData;
  const viewOnly = isRoomViewOnly(roomId);
  try {
    ws.send(JSON.stringify({
      type: 'permissions',
      role: data.role || 'guest',
      canWrite: canWrite(data.role, viewOnly),
      viewOnly,
      pingIntervalMs: WS_PING_INTERVAL_MS
    }));
  } catch {  }
}

function closeForIdentity(ws: any, code: number, reason: string, message: string, errCode: string): void {
  try { ws.send(JSON.stringify({ type: 'error', code: errCode, error: message })); } catch {  }
  try { ws.close(code, reason); } catch {  }
}

export function revalidateSocketIdentity(ws: any, force = false): boolean {
  const data = ws.data as WsData | undefined;
  if (!data?.roomId) return false;
  const userId = socketIdentity(data);
  if (!userId) return true;
  const now = Date.now();
  if (!force && data.identityCheckedAt && now - data.identityCheckedAt < IDENTITY_RECHECK_MS) return true;
  data.identityCheckedAt = now;
  let user: any = null;
  try { user = db.getUserById(userId); } catch { user = null; }
  const room = loadRoom(data.roomId);
  const isOwner = !!(room?.ownerUserId && room.ownerUserId === userId);
  if (!user && !isOwner) {
    if (!data.role || data.role === 'guest' || data.role === 'viewer') {
      const guestRole = resolveRoomRole(room, undefined, data.inviteRole);
      if (guestRole !== data.role) {
        data.role = guestRole;
        if (data.joined) sendPermissions(ws, data.roomId);
      }
      return true;
    }
    closeForIdentity(ws, 4003, 'Account disabled', 'Your account is no longer active. Sign in again to continue.', 'account-disabled');
    return false;
  }
  if (user && user.isActive === false) {
    closeForIdentity(ws, 4003, 'Account disabled', 'Your account is no longer active. Sign in again to continue.', 'account-disabled');
    return false;
  }
  const next = resolveRoomRole(room, userId, data.inviteRole);
  if (next !== data.role) {
    data.role = next;
    if (data.joined) sendPermissions(ws, data.roomId);
  }
  return true;
}

export function closeUserSockets(userId: string): number {
  let closed = 0;
  for (const [, connections] of roomConnections) {
    for (const ws of [...connections]) {
      if (socketIdentity(ws.data as WsData) !== userId) continue;
      try { ws.close(4001, 'Session ended'); closed++; } catch {  }
    }
  }
  return closed;
}

db.onUserSessionsRevoked((userId) => { closeUserSockets(userId); });

export function refreshUserSockets(userId: string): number {
  let touched = 0;
  for (const [, connections] of roomConnections) {
    for (const ws of [...connections]) {
      if (socketIdentity(ws.data as WsData) !== userId) continue;
      touched++;
      revalidateSocketIdentity(ws, true);
    }
  }
  return touched;
}

export function revokeInviteAccess(roomId: string): number {
  const connections = roomConnections.get(roomId);
  if (!connections) return 0;
  const room = loadRoom(roomId);
  const signInOnly = !room || room.allowGuests === false || !oidc.getAuthSettings().allowGuestRoomJoin;
  let touched = 0;
  for (const ws of [...connections]) {
    const data = ws.data as WsData | undefined;
    if (!data?.inviteRole) continue;
    delete data.inviteRole;
    touched++;
    const identity = socketIdentity(data);
    let account: any = null;
    if (identity) { try { account = db.getUserById(identity); } catch { account = null; } }
    if (!account && signInOnly) {
      closeForIdentity(ws, 4003, 'Invite revoked', 'The invite link you joined with was revoked. Ask the room owner for a new one.', 'invite-revoked');
      continue;
    }
    const next = resolveRoomRole(room, identity, undefined);
    if (next !== data.role) {
      data.role = next;
      if (data.joined) sendPermissions(ws, roomId);
    }
  }
  return touched;
}

export function refreshRoomRoles(roomId: string): number {
  const connections = roomConnections.get(roomId);
  if (!connections) return 0;
  const room = loadRoom(roomId);
  let changed = 0;
  for (const ws of connections) {
    const data = ws.data as WsData | undefined;
    if (!data?.authenticated) continue;
    const next = resolveRoomRole(room, socketIdentity(data), data.inviteRole);
    if (next === data.role) continue;
    data.role = next;
    changed++;
    if (data.joined) sendPermissions(ws, roomId);
  }
  return changed;
}

export function disconnectRoomGuestsAfterPasswordChange(roomId: string): number {
  const connections = roomConnections.get(roomId);
  if (!connections) return 0;
  let closed = 0;
  for (const ws of [...connections]) {
    const role = (ws.data as WsData | undefined)?.role;
    if (role === 'owner' || role === 'admin') continue;
    closeForIdentity(ws, 4004, 'Room password changed', 'The room password was changed. Enter the new password to rejoin.', 'room-password-changed');
    closed++;
  }
  return closed;
}

export function canWrite(role: RoomRole | undefined, viewOnly: boolean): boolean {
  if (role === 'owner' || role === 'admin') return true;
  if (role === 'viewer') return false;
  if (viewOnly) return false;
  return true;
}

export function isWriteAction(msg: any): boolean {
  if (!msg || typeof msg !== 'object') return false;
  if (msg.type === 'state') return true;
  if (msg.type === 'cursor' && msg.furnOp) return true;
  return false;
}

export function wsRateBucketFor(msg: any): string {
  if (msg && msg.type === 'cursor' && msg.d3 && msg.furnOp) return 'furnOp';
  return msg?.type;
}

export interface FanoutTransport {
  enabled(): boolean;
  publish(roomId: string, message: any): Promise<boolean>;
  subscribe(roomId: string, handler: (message: any) => void): Promise<() => Promise<void>>;
}

export const fanout: FanoutTransport = {
  enabled: () => REDIS_FANOUT,
  publish: (roomId, message) => redis.publishToRoom(roomId, message),
  subscribe: (roomId, handler) => redis.subscribeToRoom(roomId, handler)
};

interface FanoutSub { gen: number; unsub?: () => Promise<void>; pending: boolean }
const roomFanoutSubs = new Map<string, FanoutSub>();

export function fanoutSubscriptionCount(): number { return roomFanoutSubs.size; }

function deliverLocal(roomId: string, payload: string, exclude?: any): void {
  const connections = roomConnections.get(roomId);
  if (!connections) return;
  for (const client of connections) {
    if (client === exclude) continue;
    if (client.readyState !== 1) continue;
    try { client.send(payload); } catch {  }
  }
}

const STATE_PREFIX = '{"type":"state","state":';

const FANOUT_MERGE_TYPE = 'fanout-state';

function fanoutMergePayload(json: string, changed: string[]): string {
  return '{"type":"' + FANOUT_MERGE_TYPE + '","changed":' + JSON.stringify(changed) + ',"state":' + json + '}';
}

function applyFanoutMerge(roomId: string, payload: string): boolean {
  let msg: any;
  try { msg = JSON.parse(payload); } catch { return false; }
  if (!msg || msg.type !== FANOUT_MERGE_TYPE || !msg.state || typeof msg.state !== 'object') return false;
  const changed = validChangedKeys(msg.changed);
  const local = currentRoomDoc(roomId).doc;
  let next = msg.state;
  if (changed && local) {
    const merged = mergeChangedOntoStored(local, msg.state, changed);
    if (merged) {
      const mv = validateTopology(merged, undefined, undefined, { stringsClean: true });
      if (mv.valid) next = mv.sanitized;
    }
  }
  const json = JSON.stringify(next);
  const seq = setRoomDoc(roomId, next);
  deliverLocal(roomId, fullStatePayload(json, seq));
  if (next === msg.state) { try { noteForeignPersist(roomId, json); } catch {  } }
  else persistTopology(roomId, next, json, new Date().toISOString());
  return true;
}

export function applyFanoutMessage(roomId: string, payload: unknown): void {
  if (typeof payload !== 'string') return;
  if (payload.startsWith('{"type":"' + FANOUT_MERGE_TYPE + '"') && applyFanoutMerge(roomId, payload)) return;
  if (payload.startsWith(STATE_PREFIX) && payload.endsWith('}')) {
    const json = payload.slice(STATE_PREFIX.length, -1);
    let seq = 0;
    try { seq = setRoomDoc(roomId, JSON.parse(json)); } catch { seq = 0; }
    deliverLocal(roomId, seq ? fullStatePayload(json, seq) : payload);
    try { noteForeignPersist(roomId, json); } catch {  }
    return;
  }
  deliverLocal(roomId, payload);
}

export const fanoutStats = { published: 0, failed: 0, inFlight: 0, lastLatencyMs: 0, maxLatencyMs: 0 };

function fanoutPublish(roomId: string, payload: string): void {
  if (!fanout.enabled()) return;
  const started = performance.now();
  fanoutStats.inFlight++;
  void fanout.publish(roomId, payload).then(() => {
    fanoutStats.published++;
    const ms = performance.now() - started;
    fanoutStats.lastLatencyMs = ms;
    if (ms > fanoutStats.maxLatencyMs) fanoutStats.maxLatencyMs = ms;
  }, () => { fanoutStats.failed++; }).finally(() => { fanoutStats.inFlight--; });
}

export function fullStatePayload(json: string, seq: number, echo = false): string {
  return STATE_PREFIX + json + ',"seq":' + seq + (echo ? ',"echo":true' : '') + '}';
}

export function deltaPayload(base: number, seq: number, opsJson: string, echo = false): string {
  return '{"type":"state-delta","base":' + base + ',"seq":' + seq + (echo ? ',"echo":true' : '') + ',"ops":' + opsJson + '}';
}

export function currentRoomDoc(roomId: string): { seq: number; doc: any } {
  const existing = getRoomDoc(roomId);
  if (existing) return existing;
  const topo = currentTopology(roomId);
  const doc = topo ? sanitizeTopologyStrings(topo) : null;
  const seq = setRoomDoc(roomId, doc);
  return { seq, doc };
}

function broadcastRoom(ws: any, roomId: string, payload: string): void {
  ws.publish(roomId, payload);
  fanoutPublish(roomId, payload);
}

function ensureFanoutSubscription(roomId: string): void {
  if (!fanout.enabled()) return;
  const existing = roomFanoutSubs.get(roomId);
  if (existing) return;
  const entry: FanoutSub = { gen: 1, pending: true };
  roomFanoutSubs.set(roomId, entry);
  const gen = entry.gen;
  void fanout.subscribe(roomId, (message) => applyFanoutMessage(roomId, message))
    .then(unsub => {
      entry.pending = false;
      if (roomFanoutSubs.get(roomId) !== entry || entry.gen !== gen) {
        void unsub().catch(() => {});
        return;
      }
      entry.unsub = unsub;
    })
    .catch(err => {
      if (roomFanoutSubs.get(roomId) === entry) roomFanoutSubs.delete(roomId);
      console.error('[Fanout] subscribe failed:', err?.message);
    });
}

function releaseFanoutSubscription(roomId: string): void {
  const entry = roomFanoutSubs.get(roomId);
  if (!entry) return;
  roomFanoutSubs.delete(roomId);
  entry.gen++;
  if (entry.unsub) void entry.unsub().catch(() => {});
}

export function pushRoomReset(roomId: string, topology: any): number {
  const connections = roomConnections.get(roomId);
  if (!connections || connections.size === 0) return 0;
  const doc = sanitizeTopologyStrings(topology);
  const seq = setRoomDoc(roomId, doc);
  const payload = JSON.stringify({ type: 'initial-state', state: doc, seq });
  let sent = 0;
  for (const client of connections) {
    if (client.readyState !== 1 || !(client.data as WsData | undefined)?.joined) continue;
    try { client.send(payload); sent++; } catch {}
  }
  return sent;
}

export function broadcastRoomPermissions(roomId: string): number {
  const connections = roomConnections.get(roomId);
  if (!connections || connections.size === 0) return 0;
  const viewOnly = isRoomViewOnly(roomId);
  let sent = 0;
  for (const client of connections) {
    if (client.readyState !== 1) continue;
    const data = client.data as WsData | undefined;
    if (!data?.joined) continue;
    const role = data.role || 'guest';
    try {
      client.send(JSON.stringify({
        type: 'permissions',
        role,
        canWrite: canWrite(role, viewOnly),
        viewOnly,
        pingIntervalMs: WS_PING_INTERVAL_MS
      }));
      sent++;
    } catch {  }
  }
  return sent;
}

function denyWrite(ws: any, msg: any) {
  ws.send(JSON.stringify({
    type: 'error',
    error: 'This room is view only, your change was not saved.',
    code: 'forbidden',
    messageType: msg?.type
  }));
}

function attachToRoom(ws: any): boolean {
  const data = ws.data as WsData;
  const roomId = data?.roomId;
  if (!roomId) return false;
  if (data.attached) return true;
  if (!roomConnections.has(roomId)) roomConnections.set(roomId, new Set());
  const connections = roomConnections.get(roomId)!;
  if (MAX_CONNECTIONS_PER_ROOM > 0 && connections.size >= MAX_CONNECTIONS_PER_ROOM) {
    try {
      ws.send(JSON.stringify({ type: 'error', code: 'room-full', error: 'This room has reached its connection limit. Try again shortly.' }));
    } catch {  }
    ws.close(4008, 'Room full');
    return false;
  }
  data.attached = true;
  const wasEmpty = connections.size === 0;
  connections.add(ws);
  if (wasEmpty) ensureFanoutSubscription(roomId);
  if (!roomUsers.has(roomId)) roomUsers.set(roomId, new Map());
  ws.subscribe(roomId);
  const meta = roomMeta.get(roomId) || { connectedUsers: 0 };
  meta.connectedUsers++;
  meta.ownerWasLast = false;
  if (meta.destructTimer) { clearTimeout(meta.destructTimer); meta.destructTimer = undefined; }
  roomMeta.set(roomId, meta);
  cancelEmptyDestruction(roomId);
  cancelIdleCleanup(roomId);
  return true;
}

function stampIdentity(ws: any, roomId: string, msg: any): void {
  const wsUserId = (ws.data as WsData)?.userId;
  msg.userId = wsUserId;
  const user = roomUsers.get(roomId)?.get(wsUserId!);
  msg.userName = user?.name || '';
  if (user?.color) msg.color = user.color; else delete msg.color;
}

function rawByteLength(message: any): number {
  if (typeof message === 'string') return Buffer.byteLength(message, 'utf8');
  return (message && message.byteLength) || 0;
}

function rateLimitedReply(ws: any, messageType: string): void {
  try { ws.send(JSON.stringify({ type: 'rate-limited', messageType })); } catch {  }
}

function sendInitialState(ws: any, roomId: string): void {
  const room = loadRoom(roomId);
  const current = room ? currentRoomDoc(roomId) : null;
  if (current && current.doc) {
    ws.send(JSON.stringify({ type: 'initial-state', state: current.doc, seq: current.seq }));
  } else {
    ws.send(JSON.stringify({ type: 'initial-state', state: null, seq: current ? current.seq : 0 }));
  }
  const chatHistory = roomChatHistory.get(roomId);
  if (chatHistory && chatHistory.length > 0) {
    ws.send(JSON.stringify({ type: 'chat-history', messages: chatHistory }));
  }
}

function handleStateMessage(ws: any, roomId: string, msg: any, rawLen: number): void {
  const startedAt = performance.now();
  try { handleStateMessageInner(ws, roomId, msg, rawLen); }
  finally { noteStateMessage(performance.now() - startedAt); }
}

function handleStateMessageInner(ws: any, roomId: string, msg: any, rawLen: number): void {
  const data = ws.data as WsData;
  const changedChars = Array.isArray(msg.changed) ? Math.min(msg.changed.length * 520, 4 * 1024 * 1024) : 0;
  const guestCap = data.role === 'guest'
    ? Math.min(getMaxRoomSizeBytes(), Math.max(getMaxGuestRoomSizeBytes(), storedRoomBytes(roomId))) + 256 * 1024 + changedChars
    : 0;
  if (guestCap && rawLen > guestCap) {
    ws.send(JSON.stringify({ type: 'error', code: 'room-too-large', error: 'This room is larger than guests may save. Sign in to keep editing, or remove large images and recordings.' }));
    return;
  }
  const stateBudget = guestCap || getMaxRoomSizeBytes() + 64 * 1024;
  const userKey = data.verifiedUserId ? 'u:' + data.verifiedUserId : null;
  if (!checkWsByteBudget('state:' + data.connectionId, rawLen, stateBudget, WS_STATE_BYTES_PER_SEC)
    || (userKey && !checkWsByteBudget('state:' + userKey, rawLen, stateBudget, WS_STATE_BYTES_PER_SEC))) {
    rateLimitedReply(ws, 'state');
    return;
  }
  const topologyValidation = validateTopology(msg.state, undefined, rawLen);
  if (!topologyValidation.valid) {
    ws.send(JSON.stringify({ type: 'error', error: topologyValidation.error || 'Invalid state data' }));
    return;
  }
  let next = topologyValidation.sanitized;
  let corrected = false;
  const rawChanged = msg.changed !== undefined ? validChangedKeys(msg.changed) : null;
  const changed = rawChanged ? rawChanged.map(remapChangedKey) : null;
  const before = currentRoomDoc(roomId);
  if (changed) {
    const merged = mergeChangedOntoStored(before.doc || currentTopology(roomId), next, changed);
    if (merged) {
      const mv = validateTopology(merged, undefined, undefined, { stringsClean: true });
      if (mv.valid) {
        corrected = !deepEqual(mv.sanitized, next);
        next = mv.sanitized;
      }
    }
  }
  const json = JSON.stringify(next);
  const previousBytes = storedRoomBytes(roomId);
  if (data.role === 'guest' && json.length > getMaxGuestRoomSizeBytes() && (json.length > previousBytes || !changed)) {
    ws.send(JSON.stringify({ type: 'error', code: 'room-too-large', error: 'This room is larger than guests may save. Sign in to keep editing, or remove large images and recordings.' }));
    return;
  }
  if (!storageQuotaAllows(json.length, previousBytes)) {
    ws.send(JSON.stringify({ type: 'error', code: 'storage-full', error: STORAGE_QUOTA_ERROR }));
    return;
  }
  const ops = before.doc ? diffDoc(before.doc, next) : null;
  const seq = setRoomDoc(roomId, next);
  let opsJson: string | null = null;
  if (ops) {
    opsJson = JSON.stringify(ops);
    if (opsJson.length * 2 > json.length) opsJson = null;
  }
  let full: string | null = null;
  const fullFor = () => (full ??= fullStatePayload(json, seq));
  const delta = opsJson ? deltaPayload(before.seq, seq, opsJson) : null;
  const connections = roomConnections.get(roomId);
  if (connections) {
    for (const client of connections) {
      if (client === ws || client.readyState !== 1) continue;
      const cd = client.data as WsData | undefined;
      if (!cd?.joined) continue;
      try { client.send(delta && cd.delta ? delta : fullFor()); } catch {  }
    }
  }
  fanoutPublish(roomId, changed ? fanoutMergePayload(json, changed) : STATE_PREFIX + json + '}');
  if (ws.readyState === 1) {
    if (data.delta) {
      ws.send(opsJson ? deltaPayload(before.seq, seq, opsJson, !corrected) : fullStatePayload(json, seq, !corrected));
    } else if (corrected) {
      ws.send(fullFor());
    }
  }
  persistTopology(roomId, next, json, new Date().toISOString());
}

export const websocketHandlers = {
  open(ws: any) {
    const data = ws.data as WsData;
    if (!data?.roomId) return;
    data.connectionId = crypto.randomUUID();
    if (data.authenticated) {
      data.role = resolveRoomRole(loadRoom(data.roomId), socketIdentity(data), data.inviteRole);
      data.identityCheckedAt = Date.now();
      attachToRoom(ws);
    }
  },

  async message(ws: any, message: any) {
    const data = ws.data as WsData;
    const roomId = data?.roomId;
    const connectionId = data?.connectionId;
    if (!roomId || !connectionId) return;
    const rawLen = rawByteLength(message);

    if (!data.authenticated) {
      data.preAuthMessages = (data.preAuthMessages || 0) + 1;
      if (rawLen > PRE_AUTH_MAX_BYTES || data.preAuthMessages > PRE_AUTH_MAX_MESSAGES) {
        try { ws.send(JSON.stringify({ type: 'auth-error', error: 'Authenticate first' })); } catch {  }
        ws.close(4001, 'Not authenticated');
        return;
      }
    } else {
      if (rawLen > getMaxRoomSizeBytes() + 64 * 1024) return;
      if (!checkWsRateLimit(connectionId, 'frame')
        || !checkWsByteBudget('frame:' + connectionId, rawLen, getMaxRoomSizeBytes() + 64 * 1024, WS_BYTES_PER_SEC)) {
        rateLimitedReply(ws, 'frame');
        return;
      }
    }

    let msg;
    try { msg = JSON.parse(message.toString()); } catch { return; }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'auth') {
      if (data.authenticated) {
        ws.send(JSON.stringify({ type: 'auth-ok', pingIntervalMs: WS_PING_INTERVAL_MS }));
        return;
      }
      const token = msg.token;
      if (!token || typeof token !== 'string') {
        ws.send(JSON.stringify({ type: 'auth-error', error: 'Token required' }));
        ws.close(4001, 'Authentication failed');
        return;
      }
      const tokenValidation = await validateWsSessionToken(token, roomId);
      if (!tokenValidation.valid) {
        ws.send(JSON.stringify({ type: 'auth-error', error: 'Invalid or expired token' }));
        ws.close(4001, 'Authentication failed');
        return;
      }
      if (data.authenticated) return;
      data.authenticated = true;
      data.verifiedUserId = tokenValidation.collabUserId;
      data.inviteRole = tokenValidation.inviteRole;
      data.role = resolveRoomRole(loadRoom(roomId), tokenValidation.collabUserId, tokenValidation.inviteRole);
      data.identityCheckedAt = Date.now();
      if (!attachToRoom(ws)) return;
      ws.send(JSON.stringify({ type: 'auth-ok', pingIntervalMs: WS_PING_INTERVAL_MS }));
      return;
    }

    if (!data.authenticated) {
      ws.send(JSON.stringify({ type: 'auth-error', error: 'Authenticate first' }));
      ws.close(4001, 'Not authenticated');
      return;
    }

    const validTypes = ['join', 'leave', 'presence', 'state', 'chat', 'cursor', 'typing', 'ping', 'resync'];
    if (!msg.type || !validTypes.includes(msg.type)) return;

    const rateBucket = wsRateBucketFor(msg);
    const wsUserKey = data.verifiedUserId ? 'u:' + data.verifiedUserId : null;
    if (!checkWsRateLimit(connectionId, rateBucket) || (wsUserKey && !checkWsRateLimit(wsUserKey, rateBucket))) {
      if (rateBucket === 'furnOp') {
        let echoOp: any = msg.furnOp;
        try {
          if ((JSON.stringify(echoOp) ?? '').length > 1024) echoOp = null;
        } catch { echoOp = null; }
        ws.send(JSON.stringify({
          type: 'error', code: 'rate-limited', channel: 'furnOp',
          error: 'Too many 3D scene updates, resend.',
          op: echoOp, retryAfterMs: wsRateLimitRetryAfterMs('furnOp')
        }));
      } else {
        rateLimitedReply(ws, msg.type);
      }
      return;
    }

    if (msg.type === 'ping') {
      const pingUserId = data.userId;
      if (pingUserId && presence.enabled()) {
        void presence.touch(roomId, pingUserId).catch(() => {  });
      }
      ws.send(JSON.stringify({ type: 'pong' }));
      return;
    }

    if (msg.type !== 'join' && !data.joined) {
      ws.send(JSON.stringify({ type: 'error', code: 'join-required', error: 'Join the room before sending messages' }));
      return;
    }

    const maxSize = (msg.type === 'state' && msg.state) ? getMaxRoomSizeBytes() + 64 * 1024 : 1024;
    if (rawLen > maxSize) return;

    if (msg.type === 'resync') {
      scheduleResync(ws);
      return;
    }

    if (isWriteAction(msg)) {
      if (!revalidateSocketIdentity(ws)) return;
      if (!canWrite(data.role, isRoomViewOnly(roomId))) {
        denyWrite(ws, msg);
        return;
      }
    }

    if (msg.type === 'chat' && !getSettings().chatEnabled) {
      ws.send(JSON.stringify({ type: 'error', code: 'chat-disabled', error: 'Chat is disabled on this instance' }));
      return;
    }
    if (msg.type === 'cursor' && !msg.furnOp && !getSettings().cursorSharingEnabled) return;
    if (msg.type === 'typing' && !getSettings().chatEnabled) return;

    if (msg.type === 'chat') {
      if (!msg.text || typeof msg.text !== 'string') return;
      if (msg.text.length > 500) msg.text = msg.text.substring(0, 500);
      msg.text = msg.text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;');
      stampIdentity(ws, roomId, msg);
      if (!roomChatHistory.has(roomId)) roomChatHistory.set(roomId, []);
      const history = roomChatHistory.get(roomId)!;
      history.push({ ...msg, timestamp: Date.now() });
      if (history.length > 100) history.splice(0, history.length - 100);
      broadcastRoom(ws, roomId, JSON.stringify(msg));
      resetDestructionTimer(roomId);
      return;
    }

    if (msg.type === 'join' && msg.user && typeof msg.user === 'object') {
      let userId = msg.user.id;
      if (data.verifiedUserId) {
        if (userId !== data.verifiedUserId) {
          ws.send(JSON.stringify({ type: 'error', error: 'User ID mismatch with session token' }));
          return;
        }
      } else if (data.sessionUserId) {
        if (userId !== data.sessionUserId) {
          userId = data.sessionUserId;
          ws.send(JSON.stringify({ type: 'identity', userId }));
        }
      } else if (data.assignedUserId) {
        if (userId !== data.assignedUserId) {
          userId = data.assignedUserId;
          ws.send(JSON.stringify({ type: 'identity', userId }));
        }
      }
      if (!userId || !isValidUUID(userId)) return;
      if (data.userId && data.userId !== userId) return;

      let rawName = msg.user.name;
      if (rawName && typeof rawName === 'string') {
        rawName = rawName.substring(0, 30).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#039;').trim();
      } else {
        rawName = '';
      }
      msg.user = { id: userId, name: rawName, color: typeof msg.user.color === 'string' ? msg.user.color.slice(0, 32) : '' };
      const userName = rawName.toLowerCase().trim();
      const users = roomUsers.get(roomId)!;

      if (!roomUsedNames.has(roomId)) roomUsedNames.set(roomId, new Map());
      const usedNames = roomUsedNames.get(roomId)!;

      let clusterPresence: Map<string, any> | null = null;
      if (presence.enabled()) {
        try { clusterPresence = await presence.list(roomId); } catch { clusterPresence = null; }
        if (ws.readyState !== 1 || !data.attached) return;
      }

      const existingUser = users.get(userId);
      const isNameChange = existingUser && existingUser.name?.toLowerCase().trim() !== userName;
      const isNewUser = !existingUser;
      const firstJoinOnSocket = !data.joined;

      if (isNameChange && !getSettings().nameChangeEnabled) {
        ws.send(JSON.stringify({ type: 'name-rejected', reason: 'Name changes are disabled on this instance' }));
        return;
      }
      if (userName && (isNewUser || isNameChange)) {
        const nameOwner = usedNames.get(userName);
        if (nameOwner && nameOwner !== userId) {
          ws.send(JSON.stringify({ type: 'name-rejected', reason: 'Name already taken in this room' }));
          return;
        }
        if (clusterPresence) {
          for (const [otherId, other] of clusterPresence) {
            if (otherId === userId) continue;
            const otherName = typeof other?.name === 'string' ? other.name.toLowerCase().trim() : '';
            if (otherName && otherName === userName) {
              ws.send(JSON.stringify({ type: 'name-rejected', reason: 'Name already taken in this room' }));
              return;
            }
          }
        }
        if (isNameChange && existingUser?.name) {
          usedNames.delete(existingUser.name.toLowerCase().trim());
        }
        usedNames.set(userName, userId);
      }

      data.userId = userId;
      data.joined = true;
      data.delta = msg.delta === 1 || msg.delta === true;
      trackUserSocket(roomId, userId, ws);
      users.delete(userId);
      users.set(userId, msg.user);
      const existingUsers = Array.from(users.values()).filter(u => u.id !== userId);
      if (clusterPresence) {
        const seen = new Set<string>(existingUsers.map(u => u.id));
        seen.add(userId);
        for (const [otherId, other] of clusterPresence) {
          if (seen.has(otherId) || !other || typeof other !== 'object') continue;
          if (!isValidUUID(otherId)) continue;
          seen.add(otherId);
          existingUsers.push({
            id: otherId,
            name: typeof other.name === 'string' ? other.name.slice(0, 30) : '',
            color: typeof other.color === 'string' ? other.color.slice(0, 32) : ''
          });
          if (existingUsers.length >= MAX_ROSTER_SNAPSHOT) break;
        }
      }
      if (existingUsers.length > 0) ws.send(JSON.stringify({ type: 'users', users: existingUsers }));

      if (firstJoinOnSocket) sendInitialState(ws, roomId);
      if (isNewUser) {
        db.addActivityLog({ timestamp: new Date().toISOString(), roomId, userId, userName: rawName, eventType: "join" });
      }

      void presence.set(roomId, userId, msg.user).catch(() => {  });

      sendPermissions(ws, roomId);

      const joinMsg = JSON.stringify({ type: 'join', user: msg.user });
      const connections = roomConnections.get(roomId);
      if (connections) {
        connections.forEach(client => { if (client !== ws && client.readyState === 1) client.send(joinMsg); });
      }
      fanoutPublish(roomId, joinMsg);
    } else if (msg.type === 'presence') {
      const wsUserId = data.userId;
      if (!wsUserId) return;
      stampIdentity(ws, roomId, msg);
      const users = roomUsers.get(roomId);
      if (users) {
        const user = users.get(wsUserId);
        if (user) {
          if (Array.isArray(msg.selectedNodes)) {
            user.selectedNodes = msg.selectedNodes.filter((id: unknown) => typeof id === 'string' && /^[\w-]+$/.test(id)).slice(0, 50);
            msg.selectedNodes = user.selectedNodes;
          }
          if (typeof msg.editingNode === 'string' && /^[\w-]+$/.test(msg.editingNode)) {
            user.editingNode = msg.editingNode;
          } else if (msg.editingNode === null) {
            user.editingNode = null;
          }
        }
      }
      broadcastRoom(ws, roomId, JSON.stringify(msg));
    } else if (msg.type === 'state') {
      if (!msg.state) return;
      handleStateMessage(ws, roomId, msg, rawLen);
    } else if (msg.type !== 'join') {
      stampIdentity(ws, roomId, msg);
      broadcastRoom(ws, roomId, JSON.stringify(msg));
    }
    resetDestructionTimer(roomId);
  },

  close(ws: any) {
    const data = ws.data as WsData;
    const rs = resyncState.get(ws);
    if (rs?.timer) { clearTimeout(rs.timer); rs.timer = undefined; }
    if (data?.clientIp && !(data as any).ipReleased) {
      (data as any).ipReleased = true;
      noteWsSocketClose(data.clientIp);
    }
    if (data?.connectionId) {
      forgetWsBudgets(data.connectionId);
    }
    const roomId = data?.roomId;
    const userId = data?.userId;
    const verifiedUserId = data?.verifiedUserId;
    if (!roomId || !data?.attached) return;
    data.attached = false;
    const connections = roomConnections.get(roomId);
    if (connections) {
      connections.delete(ws);
      if (connections.size === 0) {
        roomConnections.delete(roomId);
        releaseFanoutSubscription(roomId);
      }
    }
    const otherTabs = userId ? untrackUserSocket(roomId, userId, ws) : 0;
    if (userId && otherTabs === 0) {
      const users = roomUsers.get(roomId);
      if (users) {
        const user = users.get(userId);
        users.delete(userId);
        const leaveMsg = JSON.stringify({ type: 'leave', userId });
        if (connections && connections.size > 0) {
          connections.forEach(client => { if (client.readyState === 1) client.send(leaveMsg); });
        }
        fanoutPublish(roomId, leaveMsg);
        if (users.size === 0) roomUsers.delete(roomId);
        db.addActivityLog({ timestamp: new Date().toISOString(), roomId, userId, userName: user?.name, eventType: "leave" });
        void presence.remove(roomId, userId).catch(() => {  });
      }
      const usedNames = roomUsedNames.get(roomId);
      if (usedNames) {
        for (const [name, owner] of usedNames) {
          if (owner === userId) usedNames.delete(name);
        }
        if (usedNames.size === 0) roomUsedNames.delete(roomId);
      }
    }
    ws.unsubscribe(roomId);
    const meta = roomMeta.get(roomId);
    if (meta) {
      meta.connectedUsers = Math.max(0, meta.connectedUsers - 1);
      if (meta.connectedUsers === 0) {
        const room = loadRoom(roomId);
        const identity = verifiedUserId || data?.sessionUserId;
        meta.ownerWasLast = !!(room?.ownerUserId && identity === room.ownerUserId);
        let realUser = false;
        if (identity) { try { realUser = !!db.getUserById(identity); } catch { realUser = false; } }
        meta.lastLeaverWasUser = realUser || (!!identity && (data?.role || 'guest') !== 'guest' && data?.role !== 'viewer');
        if (room) {
          if (room.destruct.mode === "empty") {
            scheduleEmptyDestruction(roomId, room.ownerUserId ? undefined : EMPTY_DESTRUCT_OWNERLESS_GRACE_MS);
          } else if (room.destruct.mode === "time") {
            scheduleDestruction(roomId, room.destruct.value);
          }
        }
        scheduleIdleCleanup(roomId);
      }
    }
  }
};
