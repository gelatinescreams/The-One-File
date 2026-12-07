import { createDecipheriv, scryptSync } from "crypto";
import { openSync, readSync, closeSync, fstatSync } from "fs";

export const BACKUP_STREAM_CHUNK = 1024 * 1024;

export interface BackupHandlers {
  onRoom(room: any): Promise<void> | void;
  onScene(roomId: string, blob: string): Promise<void> | void;
}

export class BackupScanner {
  private depth = 0;
  private inStr = false;
  private esc = false;
  private topKey: string | null = null;
  private topContainer: string | null = null;
  private strBuf: string[] | null = null;
  private lastTopStr: string | null = null;
  private cap: string[] | null = null;
  private sceneKey: string | null = null;
  private pending: Array<() => Promise<void> | void> = [];
  sawRooms = false;

  constructor(private handlers: BackupHandlers) {}

  async feed(text: string): Promise<void> {
    let segStart = 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (this.inStr) {
        if (this.esc) { this.esc = false; continue; }
        if (ch === "\\") { this.esc = true; continue; }
        if (ch === '"') {
          this.inStr = false;
          if (this.strBuf) {
            this.strBuf.push(text.slice(segStart, i + 1));
            this.finishString(this.strBuf.join(""));
            this.strBuf = null;
          }
        }
        continue;
      }
      if (ch === '"') {
        this.inStr = true;
        if (!this.cap && (this.depth === 1 || (this.depth === 2 && this.topKey === "scene3d" && this.topContainer === "{"))) {
          this.strBuf = [];
          segStart = i;
        }
        continue;
      }
      if (ch === "{" || ch === "[") {
        if (this.depth === 1) { this.topContainer = ch; if (this.topKey === "rooms" && ch === "[") this.sawRooms = true; }
        if (this.depth === 2 && this.topKey === "rooms" && this.topContainer === "[" && ch === "{") {
          this.cap = [];
          segStart = i;
        }
        this.depth++;
        continue;
      }
      if (ch === "}" || ch === "]") {
        this.depth--;
        if (this.depth === 2 && this.cap) {
          this.cap.push(text.slice(segStart, i + 1));
          const raw = this.cap.join("");
          this.cap = null;
          let room: any = null;
          try { room = JSON.parse(raw); } catch { room = null; }
          if (room && typeof room === "object") this.pending.push(() => this.handlers.onRoom(room));
        }
        if (this.depth === 1) { this.topContainer = null; this.topKey = null; }
        continue;
      }
      if (ch === ":" && this.depth === 1) { this.topKey = this.lastTopStr; continue; }
    }
    if (this.inStr && this.strBuf) this.strBuf.push(text.slice(segStart));
    if (this.cap) this.cap.push(text.slice(segStart));
    const jobs = this.pending;
    this.pending = [];
    for (const job of jobs) {
      await job();
      await new Promise<void>((r) => setImmediate(r));
    }
  }

  private finishString(raw: string): void {
    let value: string;
    try { value = JSON.parse(raw); } catch { return; }
    if (this.depth === 1) { this.lastTopStr = value; return; }
    if (this.depth === 2 && this.topKey === "scene3d") {
      if (this.sceneKey === null) { this.sceneKey = value; return; }
      const id = this.sceneKey;
      this.sceneKey = null;
      this.pending.push(() => this.handlers.onScene(id, value));
    }
  }
}

function readSlice(fd: number, start: number, length: number): Buffer {
  const buf = Buffer.alloc(length);
  let read = 0;
  while (read < length) {
    const n = readSync(fd, buf, read, length - read, start + read);
    if (n <= 0) break;
    read += n;
  }
  return read === length ? buf : buf.subarray(0, read);
}

export interface EncryptedEnvelope { salt: Buffer; iv: Buffer; tag: Buffer; dataStart: number; dataEnd: number }

export function readEncryptedEnvelope(fd: number, size: number): EncryptedEnvelope | null {
  const head = readSlice(fd, 0, Math.min(size, 1024)).toString("utf8");
  const tailLen = Math.min(size, 1024);
  const tail = readSlice(fd, size - tailLen, tailLen).toString("utf8");
  const field = (src: string, name: string) => { const m = src.match(new RegExp(`"${name}":"([A-Za-z0-9+/=]*)"`)); return m ? m[1] : null; };
  const salt = field(head, "salt");
  const iv = field(head, "iv");
  const tag = field(head, "tag") ?? field(tail, "tag");
  const marker = '"data":"';
  const at = head.indexOf(marker);
  if (!salt || !iv || !tag || at < 0) return null;
  const dataStart = Buffer.byteLength(head.slice(0, at + marker.length));
  let dataEnd: number;
  const tagAt = tail.lastIndexOf('","tag":"');
  if (tagAt >= 0 && field(head, "tag") === null) dataEnd = size - tailLen + Buffer.byteLength(tail.slice(0, tagAt));
  else {
    const close = tail.lastIndexOf('"');
    if (close < 0) return null;
    dataEnd = size - tailLen + Buffer.byteLength(tail.slice(0, close));
  }
  if (dataEnd < dataStart) return null;
  return { salt: Buffer.from(salt, "base64"), iv: Buffer.from(iv, "base64"), tag: Buffer.from(tag, "base64"), dataStart, dataEnd };
}

async function streamDecrypt(fd: number, env: EncryptedEnvelope, key: string, sink: ((text: string) => Promise<void>) | null): Promise<void> {
  const decipher = createDecipheriv("aes-256-gcm", scryptSync(key, env.salt, 32), env.iv);
  decipher.setAuthTag(env.tag);
  const decoder = new TextDecoder("utf-8");
  let carry = "";
  const step = BACKUP_STREAM_CHUNK - (BACKUP_STREAM_CHUNK % 4);
  for (let pos = env.dataStart; pos < env.dataEnd; pos += step) {
    const b64 = carry + readSlice(fd, pos, Math.min(step, env.dataEnd - pos)).toString("latin1");
    const usable = b64.length - (b64.length % 4);
    carry = b64.slice(usable);
    const plain = decipher.update(Buffer.from(b64.slice(0, usable), "base64"));
    if (sink && plain.length) await sink(decoder.decode(plain, { stream: true }));
    if (!sink) await new Promise<void>((r) => setImmediate(r));
  }
  if (carry) {
    const plain = decipher.update(Buffer.from(carry, "base64"));
    if (sink && plain.length) await sink(decoder.decode(plain, { stream: true }));
  }
  decipher.final();
  if (sink) { const rest = decoder.decode(); if (rest) await sink(rest); }
}

export type StreamOutcome = { ok: true; sawRooms: boolean } | { ok: false; reason: "missing-key" | "bad-key" | "format" };

export async function streamBackupFile(path: string, key: string, magic: string, handlers: BackupHandlers): Promise<StreamOutcome> {
  const fd = openSync(path, "r");
  try {
    const size = fstatSync(fd).size;
    const prefix = readSlice(fd, 0, Math.min(size, 64)).toString("utf8");
    const scanner = new BackupScanner(handlers);
    if (prefix.startsWith('{"format":"' + magic + '"')) {
      if (!key) return { ok: false, reason: "missing-key" };
      const env = readEncryptedEnvelope(fd, size);
      if (!env) return { ok: false, reason: "format" };
      try { await streamDecrypt(fd, env, key, null); } catch { return { ok: false, reason: "bad-key" }; }
      await streamDecrypt(fd, env, key, (t) => scanner.feed(t));
      return { ok: true, sawRooms: scanner.sawRooms };
    }
    const decoder = new TextDecoder("utf-8");
    for (let pos = 0; pos < size; pos += BACKUP_STREAM_CHUNK) {
      await scanner.feed(decoder.decode(readSlice(fd, pos, Math.min(BACKUP_STREAM_CHUNK, size - pos)), { stream: true }));
    }
    const rest = decoder.decode();
    if (rest) await scanner.feed(rest);
    return { ok: true, sawRooms: scanner.sawRooms };
  } finally {
    closeSync(fd);
  }
}
