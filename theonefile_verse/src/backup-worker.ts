import { Database } from "bun:sqlite";

declare const self: any;

self.onmessage = (e: MessageEvent) => {
  const { dbPath, out } = (e.data || {}) as { dbPath?: string; out?: string };
  try {
    if (typeof dbPath !== "string" || typeof out !== "string") throw new Error("bad snapshot request");
    const d = new Database(dbPath, { readonly: true });
    try { d.exec("PRAGMA busy_timeout = 5000"); d.prepare("VACUUM INTO ?").run(out); } finally { d.close(); }
    self.postMessage({ ok: true });
  } catch (err: any) {
    self.postMessage({ ok: false, error: String(err?.message || err) });
  }
};
