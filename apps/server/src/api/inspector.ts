/**
 * Request Inspector API (opt-in per route, redacted headers, bounded previews, replay).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { isRecord, newId, newRequestId, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store, InspectorEntryRow, InspectorBookmarkRow } from "../db/store";
import { sendJson, sendError, readJsonBody } from "../http";
import { resolveAuth, requireActiveUser, requireScope } from "../auth/context";
import { liveByRoute } from "../tunnels/registry";
import { dispatchToTunnel } from "../tunnels/handler";
import { captureInspectorEntry } from "../gateway/policy";
import { addUsage } from "../usage";
import { canReadRoute, canOperateRoute } from "./collaborators";

const ALLOWED_REPLAY_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

function canAccessInspectorEntry(store: Store, user: { id: string; role: "admin" | "user" }, x: InspectorEntryRow): boolean {
  if (user.role === "admin" || x.userId === user.id) return true;
  const r = store.db.routes.find((rt) => rt.id === x.routeId);
  return r ? canReadRoute(r, user) : false;
}

function matchesStatusFilter(status: number, raw: string): boolean {
  if (!raw) return true;
  const s = raw.trim().toLowerCase();
  if (/^[1-5]xx$/.test(s)) {
    const cls = Number(s[0]);
    return status >= cls * 100 && status < (cls + 1) * 100;
  }
  const n = Number(s);
  return n >= 100 ? status === n : true;
}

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
    requireScope(ctx, method === "GET" ? "read" : "api");
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as Parameters<typeof sendError>[1];
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/export" && method === "GET") {
    const routeId = query.get("routeId") || query.get("route") || "";
    let items = store.db.inspector.filter((x) => canAccessInspectorEntry(store, user, x));
    if (routeId) items = items.filter((x) => x.routeId === routeId);
    items = [...items].sort((a, b) => b.at - a.at).slice(0, 200);
    const base = cfg.publicBaseUrl.replace(/\/$/, "");
    const entries = items.map((x) => {
      const reqHeaders = Object.entries(x.reqHeaders).map(([name, value]) => ({ name, value }));
      const resHeaders = Object.entries(x.resHeaders).map(([name, value]) => ({ name, value }));
      const ct = x.reqHeaders["content-type"] || "text/plain";
      const resCt = x.resHeaders["content-type"] || "text/plain";
      return {
        startedDateTime: new Date(x.at).toISOString(),
        time: x.ms,
        request: {
          method: x.method,
          url: `${base}${x.path}`,
          httpVersion: "HTTP/1.1",
          headers: reqHeaders,
          queryString: [],
          headersSize: -1,
          bodySize: x.upBytes,
          ...(x.reqPreview ? { postData: { mimeType: ct, text: x.reqPreview } } : {}),
        },
        response: {
          status: x.status,
          statusText: "",
          httpVersion: "HTTP/1.1",
          headers: resHeaders,
          content: { size: x.downBytes, mimeType: resCt, text: x.resPreview },
          headersSize: -1,
          bodySize: x.downBytes,
        },
        cache: {},
        timings: { send: 0, wait: x.ms, receive: 0 },
      };
    });
    const har = JSON.stringify({ log: { version: "1.2", creator: { name: "tmin", version: "1.0.1" }, entries } }, null, 2);
    res.writeHead(200, {
      "content-type": "application/json; charset=utf-8",
      "content-disposition": 'attachment; filename="tmin-inspector.har"',
      "content-length": Buffer.byteLength(har),
      "x-request-id": requestId,
      "cache-control": "no-store",
    });
    res.end(har);
    return true;
  }

  if (path === "/api/v1/inspector/bookmarks" && method === "GET") {
    const routeId = query.get("routeId") || query.get("route") || "";
    let items = store.db.bookmarks.filter((b) => {
      if (user.role === "admin" || b.userId === user.id) return true;
      const r = store.db.routes.find((rt) => rt.id === b.routeId);
      return r ? canReadRoute(r, user) : false;
    });
    if (routeId) items = items.filter((b) => b.routeId === routeId);
    items = [...items].sort((a, b) => b.createdAt - a.createdAt);
    sendJson(res, 200, { bookmarks: items }, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/bookmarks" && method === "POST") {
    const body = (await readJsonBody(req, 65536)) as Record<string, unknown>;
    if (!isRecord(body)) {
      sendError(res, "BAD_REQUEST", "Invalid JSON body.", undefined, requestId);
      return true;
    }
    const sourceId = typeof body.inspectorId === "string" ? body.inspectorId : "";
    const src = sourceId ? store.db.inspector.find((x) => x.id === sourceId && canAccessInspectorEntry(store, user, x)) : undefined;
    if (sourceId && !src) {
      sendError(res, "NOT_FOUND", "Source captured request not found.", undefined, requestId);
      return true;
    }
    const routeId = typeof body.routeId === "string" && body.routeId ? body.routeId : (src?.routeId || "");
    if (routeId) {
      const r = store.db.routes.find((rt) => rt.id === routeId);
      if (!r || !canReadRoute(r, user)) {
        sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
        return true;
      }
    }
    if (store.db.bookmarks.filter((b) => b.userId === user.id).length >= 100) {
      sendError(res, "CONFLICT", "Maximum 100 bookmarks per account.", undefined, requestId);
      return true;
    }
    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 80) : (src ? `${src.method} ${src.path}`.slice(0, 80) : "Saved request");
    const reqMethod = typeof body.method === "string" && ALLOWED_REPLAY_METHODS.has(body.method.toUpperCase()) ? body.method.toUpperCase() : (src?.method || "GET");
    const reqPath = typeof body.path === "string" && body.path.startsWith("/") ? body.path.slice(0, 512) : (src?.path || "/");
    const hdrs: Record<string, string> = {};
    if (isRecord(body.headers)) {
      for (const [k, v] of Object.entries(body.headers)) {
        if (typeof v === "string") hdrs[k.toLowerCase().slice(0, 64)] = v.slice(0, 1024);
      }
    } else if (src) {
      for (const [k, v] of Object.entries(src.reqHeaders)) {
        if (v !== "[redacted]") hdrs[k] = v;
      }
    }
    const reqBody = typeof body.body === "string" ? body.body.slice(0, 65536) : (src?.reqPreview || "");
    const bm: InspectorBookmarkRow = {
      id: newId("bmk"),
      userId: user.id,
      routeId,
      name,
      method: reqMethod,
      path: reqPath,
      headers: hdrs,
      body: reqBody,
      createdAt: Date.now(),
      ...(src ? { sourceInspectorId: src.id } : {}),
    };
    await store.tx(() => {
      store.db.bookmarks.push(bm);
    });
    sendJson(res, 201, { bookmark: bm }, requestId);
    return true;
  }

  const mBmDel = path.match(/^\/api\/v1\/inspector\/bookmarks\/([\w-]+)$/);
  if (mBmDel && method === "DELETE") {
    const idx = store.db.bookmarks.findIndex((b) => b.id === mBmDel[1] && (user.role === "admin" || b.userId === user.id));
    if (idx < 0) {
      sendError(res, "NOT_FOUND", "Bookmark not found.", undefined, requestId);
      return true;
    }
    await store.tx(() => {
      store.db.bookmarks.splice(idx, 1);
    });
    sendJson(res, 200, { ok: true }, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/requests" && method === "GET") {
    const routeId = query.get("routeId") || query.get("route") || "";
    const tunnelId = query.get("tunnelId") || "";
    const mFilter = (query.get("method") || "").toUpperCase();
    const statusRaw = query.get("status") || "";
    const search = (query.get("q") || query.get("search") || "").toLowerCase();
    const limit = Math.min(100, Math.max(1, Number(query.get("limit") || 50)));
    let items = store.db.inspector.filter((x) => canAccessInspectorEntry(store, user, x));
    if (routeId) items = items.filter((x) => x.routeId === routeId);
    if (tunnelId) items = items.filter((x) => x.tunnelId === tunnelId);
    if (mFilter) items = items.filter((x) => x.method === mFilter);
    if (statusRaw) items = items.filter((x) => matchesStatusFilter(x.status, statusRaw));
    if (search) {
      items = items.filter((x) =>
        x.path.toLowerCase().includes(search) ||
        x.requestId.toLowerCase().includes(search) ||
        x.method.toLowerCase().includes(search) ||
        x.reqPreview.toLowerCase().includes(search) ||
        x.resPreview.toLowerCase().includes(search),
      );
    }
    items = [...items].sort((a, b) => b.at - a.at).slice(0, limit);
    sendJson(res, 200, { requests: items }, requestId);
    return true;
  }

  if (path === "/api/v1/inspector/requests" && method === "DELETE") {
    const routeId = query.get("routeId") || query.get("route") || "";
    await store.tx(() => {
      store.db.inspector = store.db.inspector.filter((x) => {
        if (x.userId !== user.id) return true;
        if (routeId && x.routeId !== routeId) return true;
        return false;
      });
    });
    sendJson(res, 200, { ok: true }, requestId);
    return true;
  }

  const mDetail = path.match(/^\/api\/v1\/inspector\/requests\/([\w-]+)(\/replay|\/pin)?$/);
  if (mDetail) {
    const row = store.db.inspector.find((x) => x.id === mDetail[1] && canAccessInspectorEntry(store, user, x));
    if (!row) {
      sendError(res, "NOT_FOUND", "Captured request not found.", undefined, requestId);
      return true;
    }
    if (method === "GET" && !mDetail[2]) {
      sendJson(res, 200, { request: row }, requestId);
      return true;
    }
    if (method === "POST" && mDetail[2] === "/pin") {
      const route = store.db.routes.find((r) => r.id === row.routeId);
      if (route && !canOperateRoute(route, user)) {
        sendError(res, "FORBIDDEN", "Operator or owner access required.", undefined, requestId);
        return true;
      }
      const body = (await readJsonBody(req, 1024)) as Record<string, unknown>;
      const next = isRecord(body) && typeof body.pinned === "boolean" ? body.pinned : !row.pinned;
      await store.tx(() => {
        row.pinned = next;
      });
      sendJson(res, 200, { request: row }, requestId);
      return true;
    }
    if (method === "POST" && mDetail[2] === "/replay") {
      const route = store.db.routes.find((r) => r.id === row.routeId);
      if (!route) {
        sendError(res, "NOT_FOUND", "Route no longer exists.", undefined, requestId);
        return true;
      }
      if (!canOperateRoute(route, user)) {
        sendError(res, "FORBIDDEN", "Operator or owner access required to replay requests.", undefined, requestId);
        return true;
      }
      const overrides = (await readJsonBody(req, 65536)) as Record<string, unknown>;
      const repMethod = isRecord(overrides) && typeof overrides.method === "string"
        ? overrides.method.trim().toUpperCase()
        : row.method;
      if (!ALLOWED_REPLAY_METHODS.has(repMethod)) {
        sendError(res, "BAD_REQUEST", `Method ${repMethod} not supported.`, undefined, requestId);
        return true;
      }
      const repPath = isRecord(overrides) && typeof overrides.path === "string"
        ? (overrides.path.trim().startsWith("/") ? overrides.path.trim().slice(0, 512) : `/${overrides.path.trim().slice(0, 511)}`)
        : row.path;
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
      if (isRecord(overrides) && isRecord(overrides.headers)) {
        for (const [k, v] of Object.entries(overrides.headers)) {
          const lk = k.trim().toLowerCase();
          if (!/^[a-z0-9-]+$/.test(lk) || lk === "host" || lk === "content-length") continue;
          if (typeof v === "string") headers[lk] = v.replace(/[\r\n]/g, "").slice(0, 1024);
        }
      }
      headers["x-request-id"] = replayRid;
      headers["x-tmin-replay"] = row.requestId;
      const bodyStr = isRecord(overrides) && typeof overrides.body === "string"
        ? overrides.body
        : (row.reqPreview && !row.reqPreview.startsWith("[binary ") ? row.reqPreview : "");
      const body = bodyStr ? Buffer.from(bodyStr, "utf8") : Buffer.alloc(0);
      const started = Date.now();
      try {
        const out = await dispatchToTunnel(
          tunnel,
          { requestId: replayRid, method: repMethod, path: repPath, headers, wsUpgrade: false },
          body,
          { cfg },
          { userId: route.userId, anonSessionId: null, routeId: route.id },
          { timeoutMs: route.timeoutMs, maxBodyBytes: route.maxBodyBytes },
        );
        const down = out.chunks.reduce((n, c) => n + c.length, 0);
        const durationMs = Date.now() - started;
        const bodyPreview = Buffer.concat(out.chunks).subarray(0, cfg.inspectorMaxBodyBytes).toString("utf8");
        addUsage(store, route.userId, body.length, down);
        captureInspectorEntry(store, cfg, route, {
          requestId: replayRid,
          tunnelId: tunnel.id,
          method: repMethod,
          path: repPath,
          status: out.status,
          ms: durationMs,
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
            ms: durationMs,
            downBytes: down,
            preview: bodyPreview,
          },
          replay: {
            requestId: replayRid,
            status: out.status,
            headers: out.headers,
            bodyPreview,
            durationMs,
            origStatus: row.status,
            bodyChanged: bodyPreview !== row.resPreview,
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
