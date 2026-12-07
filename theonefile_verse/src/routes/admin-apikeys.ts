import * as db from "../database";
import { getClientIP, apiError, validateAdminOrApiKey, readJsonLimited, withoutSecretSettings } from "../security";
import { isInstanceSettingKey } from "../config";
import { roomJsonWithRawTopology } from "../rooms";
import { securityHeaders } from "../security";
import { hashApiKey } from "../tokens";
import { generateSecureToken } from "../oidc";

export const VALID_PERMISSIONS = ["read", "write", "admin"];

const ROUTE_BODY_CAP = 64 * 1024;

export async function handle(req: Request, path: string, url: URL, corsHeaders: Record<string, string>): Promise<Response | null> {
  if (path === "/api/admin/api-keys" && req.method === "GET") {
    const { user, apiKey } = await validateAdminOrApiKey(req, "admin");
    if (!user && !apiKey) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: corsHeaders });
    }
    const keys = db.listApiKeys();
    return Response.json({ keys }, { headers: corsHeaders });
  }

  if (path === "/api/admin/api-keys" && req.method === "POST") {
    const { user, apiKey } = await validateAdminOrApiKey(req, "admin");
    if (!user && !apiKey) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: corsHeaders });
    }
    try {
      const body = await readJsonLimited(req, ROUTE_BODY_CAP);
      if (!body.name || typeof body.name !== "string") return Response.json({ error: "Name required" }, { status: 400, headers: corsHeaders });
      const id = crypto.randomUUID();
      const rawKey = `tof_${generateSecureToken(32)}`;
      const keyHash = await hashApiKey(rawKey);
      const permissions = body.permissions === undefined ? ["read"] : body.permissions;
      if (!Array.isArray(permissions) || permissions.length === 0 ||
          !permissions.every((p: any) => typeof p === "string" && VALID_PERMISSIONS.includes(p))) {
        return Response.json({ error: `permissions must include at least one of ${VALID_PERMISSIONS.join(", ")}` }, { status: 400, headers: corsHeaders });
      }
      const expiresAt = body.expiresInDays ? new Date(Date.now() + body.expiresInDays * 24 * 60 * 60 * 1000).toISOString() : null;
      db.createApiKey({ id, name: body.name, keyHash, permissions, createdAt: new Date().toISOString(), expiresAt, active: true });
      const actor = user ? user.id : `apikey:${apiKey!.name}`;
      db.addAuditLog({ timestamp: new Date().toISOString(), action: "api_key_created", actor, actorIp: getClientIP(req), targetType: "api_key", targetId: id, details: { name: body.name } });
      return Response.json({ id, key: rawKey, name: body.name, permissions, expiresAt }, { headers: corsHeaders });
    } catch (e: any) { return apiError(e, corsHeaders); }
  }

  if (path.match(/^\/api\/admin\/api-keys\/[\w-]+$/) && req.method === "DELETE") {
    const { user, apiKey } = await validateAdminOrApiKey(req, "admin");
    if (!user && !apiKey) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: corsHeaders });
    }
    const keyId = path.split("/")[4];
    if (db.deactivateApiKey(keyId)) {
      const actor = user ? user.id : `apikey:${apiKey!.name}`;
      db.addAuditLog({ timestamp: new Date().toISOString(), action: "api_key_revoked", actor, actorIp: getClientIP(req), targetType: "api_key", targetId: keyId });
      return Response.json({ revoked: true }, { headers: corsHeaders });
    }
    return Response.json({ error: "API key not found" }, { status: 404, headers: corsHeaders });
  }

  if (path === "/api/admin/export" && req.method === "GET") {
    const { user, apiKey } = await validateAdminOrApiKey(req, "read");
    if (!user && !apiKey) {
      return Response.json({ error: "Unauthorized" }, { status: 401, headers: corsHeaders });
    }
    const fullScope = !!user || !!apiKey?.permissions.includes("admin");
    const rooms = db.listRooms();
    const all = db.getAllSettings();
    const settings: Record<string, any> = {};
    for (const [k, v] of Object.entries(withoutSecretSettings(all))) if (isInstanceSettingKey(k)) settings[k] = v;
    if (!fullScope) delete settings.webhookUrl;
    const actor = user ? user.id : `apikey:${apiKey!.name}`;
    db.addAuditLog({ timestamp: new Date().toISOString(), action: "data_exported", actor, actorIp: getClientIP(req), details: { roomCount: rooms.length } });
    const enc = new TextEncoder();
    let i = -1;
    const body = new ReadableStream({
      pull(controller) {
        if (i === -1) { controller.enqueue(enc.encode(`{"version":1,"exportedAt":${JSON.stringify(new Date().toISOString())},"rooms":[`)); i = 0; return; }
        if (i < rooms.length) {
          const r = rooms[i];
          controller.enqueue(enc.encode((i ? "," : "") + roomJsonWithRawTopology(r, !fullScope)));
          i++;
          return;
        }
        controller.enqueue(enc.encode(`],"settings":${JSON.stringify(settings)}}`));
        controller.close();
      }
    });
    return new Response(body, { headers: { "Content-Type": "application/json", "Content-Disposition": `attachment; filename="theonefile_export_${new Date().toISOString().slice(0, 10)}.json"`, ...securityHeaders } });
  }

  return null;
}
