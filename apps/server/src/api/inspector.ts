/**
 * Request Inspector API (opt-in per route, redacted headers, bounded previews, replay).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { newRequestId, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { sendJson, sendError } from "../http";
import { resolveAuth, requireActiveUser } from "../auth/context";
import { liveByRoute } from "../tunnels/registry";
import { dispatchToTunnel } from "../tunnels/handler";
import { captureInspectorEntry } from "../gateway/policy";
import { addUsage } from "../usage";

export async function handleInspector(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  cfg: AppConfig,
  path: string,
  query: URLSearchParams,
  requestId: string,
): Promise<boolean> {
  if (!path.startsWith("/api/v1/inspector")) return false;
  const method = (req.method || "GET").toUpperCase();
  const ctx = resolveAuth(store, req);
  let user: ReturnType<typeof requireActiveUser>;
  try {
    user = requireActiveUser(ctx);
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as Parameters<typeof sendError>[1];
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/requests" && method === "GET") {
    const routeId = query.get("routeId") || "";
    const tunnelId = query.get("tunnelId") || "";
    const mFilter = (query.get("method") || "").toUpperCase();
    const statusFilter = Number(query.get("status") || "0");
    const search = (query.get("search") || "").toLowerCase();
    const limit = Math.min(100, Math.max(1, Number(query.get("limit") || 50)));
    let items = store.db.inspector.filter((x) => user.role === "admin" || x.userId === user.id);
    if (routeId) items = items.filter((x) => x.routeId === routeId);
    if (tunnelId) items = items.filter((x) => x.tunnelId === tunnelId);
    if (mFilter) items = items.filter((x) => x.method === mFilter);
    if (statusFilter >= 100) items = items.filter((x) => x.status === statusFilter);
    if (search) items = items.filter((x) => x.path.toLowerCase().includes(search) || x.requestId.toLowerCase().includes(search));
    items = [...items].sort((a, b) => b.at - a.at).slice(0, limit);
    sendJson(res, 200, { requests: items }, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/requests" && method === "DELETE") {
    await store.tx(() => {
      store.db.inspector = store.db.inspector.filter((x) => x.userId !== user.id);
    });
    sendJson(res, 200, { ok: true }, requestId);
    return true;
  }

  const mDetail = path.match(/^\/api\/v1\/inspector\/requests\/([\w-]+)(\/replay)?$/);
  if (mDetail) {
    const row = store.db.inspector.find((x) => x.id === mDetail[1] && (user.role === "admin" || x.userId === user.id));
    if (!row) {
      sendError(res, "NOT_FOUND", "Captured request not found.", undefined, requestId);
      return true;
    }
    if (method === "GET" && !mDetail[2]) {
      sendJson(res, 200, { request: row }, requestId);
      return true;
    }
    if (method === "POST" && mDetail[2] === "/replay") {
      const route = store.db.routes.find((r) => r.id === row.routeId);
      if (!route) {
        sendError(res, "NOT_FOUND", "Route no longer exists.", undefined, requestId);
        return true;
      }
      const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
      const tunnel = liveByRoute(routePath);
      if (!tunnel) {
        sendError(res, "ROUTE_OFFLINE", "No live tunnel connected on this route to replay.", undefined, requestId);
        return true;
      }
      const replayRid = newRequestId();
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(row.reqHeaders)) {
        if (v !== "[redacted]") headers[k] = v;
      }
      headers["x-request-id"] = replayRid;
      headers["x-tmin-replay"] = row.requestId;
      const body = row.reqPreview && !row.reqPreview.startsWith("[binary ") ? Buffer.from(row.reqPreview, "utf8") : Buffer.alloc(0);
      const started = Date.now();
      try {
        const out = await dispatchToTunnel(
          tunnel,
          { requestId: replayRid, method: row.method, path: row.path, headers, wsUpgrade: false },
          body,
          { cfg },
          { userId: route.userId, anonSessionId: null, routeId: route.id },
        );
        const down = out.chunks.reduce((n, c) => n + c.length, 0);
        addUsage(store, route.userId, body.length, down);
        captureInspectorEntry(store, cfg, route, {
          requestId: replayRid,
          tunnelId: tunnel.id,
          method: row.method,
          path: row.path,
          status: out.status,
          ms: Date.now() - started,
          clientIp: "replay",
          reqHeaders: headers,
          resHeaders: out.headers,
          reqBody: body,
          resChunks: out.chunks,
          upBytes: body.length,
          downBytes: down,
        });
        sendJson(res, 200, {
          replayed: {
            requestId: replayRid,
            status: out.status,
            ms: Date.now() - started,
            downBytes: down,
            preview: Buffer.concat(out.chunks).subarray(0, cfg.inspectorMaxBodyBytes).toString("utf8"),
          },
        }, requestId);
      } catch (e: unknown) {
        const code = ((e as { code?: string }).code || "UPSTREAM_UNAVAILABLE") as Parameters<typeof sendError>[1];
        sendError(res, code, (e as Error).message, undefined, requestId);
      }
      return true;
    }
  }

  return false;
}
