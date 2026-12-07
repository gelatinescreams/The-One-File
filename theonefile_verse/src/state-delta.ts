export type DeltaPath = Array<string | number>;
export interface DeltaOp { p: DeltaPath; v?: any; d?: 1 }

export const DELTA_MAX_DEPTH = 5;
export const DELTA_MAX_OPS = 4000;

const isObj = (v: any) => !!v && typeof v === "object" && !Array.isArray(v);
const own = (o: any, k: string) => Object.prototype.hasOwnProperty.call(o, k);

export function deepEqual(a: any, b: any): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b || a === null || b === null || typeof a !== "object") return false;
  const aa = Array.isArray(a), ba = Array.isArray(b);
  if (aa !== ba) return false;
  if (aa) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!deepEqual(a[i], b[i])) return false;
    return true;
  }
  const ka = Object.keys(a), kb = Object.keys(b);
  if (ka.length !== kb.length) return false;
  for (const k of ka) {
    if (!own(b, k)) return false;
    if (!deepEqual(a[k], b[k])) return false;
  }
  return true;
}

function walk(prev: any, next: any, path: DeltaPath, depth: number, out: DeltaOp[]): boolean {
  if (out.length > DELTA_MAX_OPS) return false;
  if (prev === next) return true;
  if (depth < DELTA_MAX_DEPTH && isObj(prev) && isObj(next)) {
    for (const k of Object.keys(prev)) {
      if (!own(next, k)) out.push({ p: path.concat(k), d: 1 });
    }
    for (const k of Object.keys(next)) {
      if (own(prev, k)) { if (!walk(prev[k], next[k], path.concat(k), depth + 1, out)) return false; }
      else out.push({ p: path.concat(k), v: next[k] });
    }
    return true;
  }
  if (depth < DELTA_MAX_DEPTH && Array.isArray(prev) && Array.isArray(next) && prev.length === next.length) {
    for (let i = 0; i < next.length; i++) {
      if (!walk(prev[i], next[i], path.concat(i), depth + 1, out)) return false;
    }
    return true;
  }
  if (!deepEqual(prev, next)) out.push({ p: path, v: next });
  return true;
}

export function diffDoc(prev: any, next: any): DeltaOp[] | null {
  if (!isObj(prev) || !isObj(next)) return null;
  const out: DeltaOp[] = [];
  if (!walk(prev, next, [], 0, out)) return null;
  if (out.length > DELTA_MAX_OPS) return null;
  return out;
}

const BAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function applyDelta(doc: any, ops: DeltaOp[]): any {
  const root = JSON.parse(JSON.stringify(doc));
  for (const op of ops) {
    if (!op || !Array.isArray(op.p) || op.p.length === 0) continue;
    if (op.p.some(k => typeof k === "string" && BAD_KEYS.has(k))) continue;
    let cur = root;
    let ok = true;
    for (let i = 0; i < op.p.length - 1; i++) {
      const k = op.p[i] as any;
      if (cur === null || typeof cur !== "object" || !(k in cur)) { ok = false; break; }
      cur = cur[k];
    }
    if (!ok || cur === null || typeof cur !== "object") continue;
    const last = op.p[op.p.length - 1] as any;
    if (op.d) {
      if (Array.isArray(cur)) cur.splice(last, 1); else delete cur[last];
    } else {
      cur[last] = op.v === undefined ? null : JSON.parse(JSON.stringify(op.v));
    }
  }
  return root;
}
