import { createHash } from "crypto";
import { imgHostsFor, connectHostsFor } from "./env";

export interface HtmlCspInfo {
  scriptHashes: string[];
  handlerHashes: string[];
  handlerExact: string[];
  handlerPatterns: string[];
}

export interface PreparedRoomHtml { html: string; info: HtmlCspInfo }

export const HANDLER_ATTR_PREFIX = "data-collab-on";

const EVENTS = "click|dblclick|change|input|load|error|submit|keydown|keyup|keypress|focus|blur|mousedown|mouseup|mouseover|mouseout|mouseenter|mouseleave|dragstart|dragover|dragenter|dragleave|dragend|drop|contextmenu|wheel|scroll";
const SCRIPT_RE = /<script(\s[^>]*)?>([\s\S]*?)<\/script\s*>/gi;
const MARKUP_HANDLER_RE = new RegExp(`(\\s)on(${EVENTS})(\\s*=\\s*)"([^"]*)"`, "gi");
const SCRIPT_HANDLER_RE = new RegExp(`(\\s)on(${EVENTS})=(\\\\?")((?:[^"\\\\]|\\\\.)*?)\\\\?"`, "g");
const MAX_HANDLER_HASHES = 16;

function sha256(text: string): string {
  return "'sha256-" + createHash("sha256").update(text, "utf8").digest("base64") + "'";
}

function decodeEntities(v: string): string {
  return v.replace(/&gt;/g, ">").replace(/&lt;/g, "<").replace(/&quot;/g, '"').replace(/&#0*39;/g, "'").replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

function isExecutableScript(attrs: string): boolean {
  if (/\ssrc\s*=/i.test(attrs)) return false;
  const t = attrs.match(/\stype\s*=\s*["']?([^"'\s>]+)/i);
  if (!t) return true;
  const type = t[1].toLowerCase();
  return type === "text/javascript" || type === "module" || type === "application/javascript";
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const PLACEHOLDER_RE = /\$\{\s*[A-Za-z_][\w.]*\s*(?:[+-]\s*\d+\s*)?\}|'\s*\+\s*[A-Za-z_][\w.]*\s*(?:[+-]\s*\d+\s*)?\+\s*'/g;

export function templateToPattern(template: string): string | null {
  const parts = template.split(PLACEHOLDER_RE);
  const holes = template.match(PLACEHOLDER_RE) || [];
  if (!holes.length) return null;
  if (/\$\{|'\s*\+/.test(parts.join(""))) return null;
  let out = "^";
  for (let i = 0; i < parts.length; i++) {
    out += escapeRegex(parts[i]);
    if (i < holes.length) out += "(-?\\d+)";
  }
  return out + "$";
}

export function isWindowOnlyHandler(src: string): boolean {
  const stmts = src.split(";").map(s => s.trim()).filter(Boolean);
  return stmts.length > 0 && stmts.every(s => /^window\.[A-Za-z]+\(\)$/.test(s));
}

const cache = new Map<string, PreparedRoomHtml>();

export function prepareRoomHtml(html: string): PreparedRoomHtml {
  const key = html.length + ":" + createHash("sha1").update(html).digest("hex");
  const hit = cache.get(key);
  if (hit) return hit;
  const scriptHashes: string[] = [];
  const handlerExact = new Set<string>();
  const handlerPatterns = new Set<string>();
  const keptConstants = new Set<string>();
  let out = "";
  let last = 0;

  const rewriteMarkup = (chunk: string) => chunk.replace(MARKUP_HANDLER_RE, (_m, sp, ev, eq, value) => {
    handlerExact.add(decodeEntities(value));
    return `${sp}${HANDLER_ATTR_PREFIX}${ev.toLowerCase()}${eq}"${value}"`;
  });

  SCRIPT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SCRIPT_RE.exec(html)) !== null) {
    out += rewriteMarkup(html.slice(last, m.index));
    last = m.index + m[0].length;
    const attrs = m[1] || "";
    if (!isExecutableScript(attrs)) { out += m[0]; continue; }
    const body = m[2].replace(SCRIPT_HANDLER_RE, (whole, sp, ev, q, raw) => {
      const value = raw.replace(/\\"/g, '"');
      const pattern = templateToPattern(value);
      if (pattern) { handlerPatterns.add(pattern); return `${sp}${HANDLER_ATTR_PREFIX}${ev}=${q}${raw}${q}`; }
      if (/\$\{|'\s*\+/.test(value)) return whole;
      if (isWindowOnlyHandler(value)) { keptConstants.add(value); return whole; }
      handlerExact.add(value);
      return `${sp}${HANDLER_ATTR_PREFIX}${ev}=${q}${raw}${q}`;
    });
    if (body.trim()) scriptHashes.push(sha256(body));
    const close = m[0].slice(m[0].lastIndexOf("</"));
    const open = m[0].slice(0, m[0].length - close.length - m[2].length);
    out += open + body + close;
  }
  out += rewriteMarkup(html.slice(last));
  const handlerHashes = [...keptConstants].slice(0, MAX_HANDLER_HASHES).map(sha256);
  const prepared: PreparedRoomHtml = {
    html: out,
    info: { scriptHashes: [...new Set(scriptHashes)], handlerHashes, handlerExact: [...handlerExact], handlerPatterns: [...handlerPatterns] }
  };
  if (cache.size > 4) cache.clear();
  cache.set(key, prepared);
  return prepared;
}

export function analyzeHtml(html: string): HtmlCspInfo {
  return prepareRoomHtml(html).info;
}

export function roomCsp(info: HtmlCspInfo | null, env: Record<string, string | undefined> = process.env): string {
  const scriptSrc = ["'self'"];
  if (info) {
    scriptSrc.push(...info.scriptHashes);
    if (info.handlerHashes.length) scriptSrc.push("'unsafe-hashes'", ...info.handlerHashes);
  }
  const img = ["'self'", "data:", "blob:", ...imgHostsFor(env)];
  return [
    "default-src 'self'",
    `script-src ${scriptSrc.join(" ")}`,
    "style-src 'self' 'unsafe-inline'",
    `img-src ${img.join(" ")}`,
    "font-src 'self'",
    `connect-src ${["'self'", ...connectHostsFor(env)].join(" ")}`,
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join("; ");
}
