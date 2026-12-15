/**
 * Worker Wave 2 APIs: analytics, notifications, collaborators, circuit/cache/health actions, bookmarks, webhook deliveries.
 * Zero node:* imports.
 */
import { computeAnalytics } from "../../../packages/shared/src/analytics";
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore, RouteRow, UserRow, InspectorBookmarkRow, RouteHealthState } from "./db";
import { newId, newRequestId } from "./crypto";
import { jsonRes, errRes, readJsonBody, clientIp, requireActiveUser, requireAdmin, requireScope, audit, type AuthCtx } from "./helpers";
import { deliverWebhook, emitWebhook } from "./policy";
import { resetCircuit, purgeRouteCache, pushWorkerNotification } from "./resilience";
import type { TunnelHubRuntime } from "./tunnel";
import type { RealtimeHub } from "./api-chat";

export type RouteAccessRole = "owner" | "admin" | "operator" | "viewer" | null;

export function routeAccessFor(route: RouteRow, user: Pick<UserRow, "id" | "role">): RouteAccessRole {
  if (user.role === "admin" || route.userId === user.id) return "owner";
  const c = (route.collaborators || []).find((x) => x.userId === user.id);
  return c ? c.role : null;
}

export function canReadRoute(route: RouteRow, user: Pick<UserRow, "id" | "role">): boolean {
  return routeAccessFor(route, user) !== null;
}

export function canOperateRoute(route: RouteRow, user: Pick<UserRow, "id" | "role">): boolean {
  const role = routeAccessFor(route, user);
  return role === "owner" || role === "admin" || role === "operator";
}

export function canManageRoute(route: RouteRow, user: Pick<UserRow, "id" | "role">): boolean {
  const role = routeAccessFor(route, user);
  return role === "owner" || role === "admin";
}

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export async function handleWorkerWave2Api(
  req: Request,
  store: WorkerStore,
  cfg: WorkerConfig,
  rt: TunnelHubRuntime,
  url: URL,
  ctx: AuthCtx,
  requestId: string,
  hub?: RealtimeHub,
): Promise<Response | null> {
  const path = url.pathname;
  const method = req.method.toUpperCase();
  const ip = clientIp(req);

  // ---- Analytics ----
  if (method === "GET" && path === "/api/v1/me/analytics") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const includeShared = url.searchParams.get("includeShared") === "1";
    const routes = store.db.routes.filter((r) => (includeShared ? canReadRoute(r, u) : r.userId === u.id));
    const rIds = new Set(routes.map((r) => r.id));
    const tIds = new Set(store.db.tunnels.filter((t) => t.userId === u.id).map((t) => t.id));
    const logs = store.db.requestLogs.filter((l) => rIds.has(l.routeId) || tIds.has(l.tunnelId));
    return jsonRes(200, { analytics: computeAnalytics(logs, routes) }, requestId);
  }
  if (method === "GET" && path === "/api/v1/admin/analytics") {
    requireAdmin(ctx);
    const analytics = computeAnalytics(store.db.requestLogs, store.db.routes);
    return jsonRes(200, {
      analytics: {
        ...analytics,
        system: {
          totalUsers: store.db.users.length,
          activeUsers: store.db.users.filter((u) => u.status === "active").length,
          pendingUsers: store.db.users.filter((u) => u.status === "pending").length,
          liveTunnels: rt.liveCount(),
          totalRoutes: store.db.routes.length,
        },
      },
    }, requestId);
  }

  // ---- Notifications ----
  if (method === "GET" && path === "/api/v1/me/notifications") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const unreadOnly = url.searchParams.get("unreadOnly") === "1" || url.searchParams.get("unread") === "1";
    const mine = store.db.notifications.filter((n) => n.userId === u.id);
    const unreadCount = mine.filter((n) => !n.read).length;
    const list = (unreadOnly ? mine.filter((n) => !n.read) : mine).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 100);
    return jsonRes(200, { notifications: list, unreadCount }, requestId);
  }
  if (method === "POST" && path === "/api/v1/me/notifications/read") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 8192);
    const ids = Array.isArray(body.ids) ? new Set(body.ids.filter((x): x is string => typeof x === "string")) : null;
    const all = !ids || body.all === true;
    for (const n of store.db.notifications) {
      if (n.userId === u.id && (all || (ids && ids.has(n.id)))) n.read = true;
    }
    store.flush();
    const unreadCount = store.db.notifications.filter((n) => n.userId === u.id && !n.read).length;
    return jsonRes(200, { ok: true, unreadCount }, requestId);
  }

  // ---- Route Collaborators, Circuit, Cache, Health-check ----
  const mCollab = path.match(/^\/api\/v1\/routes\/([\w-]+)\/collaborators(?:\/([\w-]+))?$/);
  if (mCollab) {
    const u = requireActiveUser(ctx);
    requireScope(ctx, method === "GET" ? "read" : "api");
    const route = store.db.routes.find((r) => r.id === mCollab[1]);
    if (!route || !canReadRoute(route, u)) return errRes("NOT_FOUND", "Route not found.", requestId);
    const targetUid = mCollab[2];
    if (method === "GET" && !targetUid) return jsonRes(200, { collaborators: route.collaborators || [] }, requestId);
    if (method === "POST" && !targetUid) {
      if (!canManageRoute(route, u)) return errRes("FORBIDDEN", "Only route owners or admin collaborators can invite collaborators.", requestId);
      const body = await readJsonBody(req, 4096);
      const role = body.role === "viewer" || body.role === "operator" || body.role === "admin" ? body.role : "viewer";
      const uname = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
      const uid = typeof body.userId === "string" ? body.userId.trim() : "";
      if (!uname && !uid) return errRes("BAD_REQUEST", "username or userId is required.", requestId);
      const target = store.db.users.find((x) => (uid ? x.id === uid : x.usernameLower === uname));
      if (!target || target.status !== "active") return errRes("NOT_FOUND", "Active user not found.", requestId);
      if (target.id === route.userId) return errRes("CONFLICT", "Route owner cannot be added as a collaborator.", requestId);
      if (!Array.isArray(route.collaborators)) route.collaborators = [];
      let entry = route.collaborators.find((c) => c.userId === target.id);
      const created = !entry;
      if (entry) {
        entry.role = role;
        entry.username = target.usernameLower;
      } else {
        entry = { userId: target.id, username: target.usernameLower, role, addedAt: Date.now() };
        route.collaborators.push(entry);
      }
      const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
      pushWorkerNotification(store, target.id, "collaborator.invited", "Route collaborator invite", `${u.usernameLower} granted you ${role} access on ${routePath}.`, (ev, d, id) => hub?.emitEvent(ev, d, id ?? null), { routeId: route.id, role });
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.collaborator.add", target: `${route.id}:${target.usernameLower}:${role}`, result: "ok", ip });
      store.flush();
      return jsonRes(created ? 201 : 200, { collaborator: entry, collaborators: route.collaborators }, requestId);
    }
    if (method === "DELETE" && targetUid) {
      if (!canManageRoute(route, u) && u.id !== targetUid) return errRes("FORBIDDEN", "Insufficient permissions to remove collaborator.", requestId);
      const idx = (route.collaborators || []).findIndex((c) => c.userId === targetUid);
      if (idx < 0) return errRes("NOT_FOUND", "Collaborator not found.", requestId);
      route.collaborators!.splice(idx, 1);
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.collaborator.remove", target: `${route.id}:${targetUid}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true, collaborators: route.collaborators || [] }, requestId);
    }
  }

  const mCircuit = path.match(/^\/api\/v1\/routes\/([\w-]+)\/circuit\/reset$/);
  if (mCircuit && method === "POST") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const route = store.db.routes.find((r) => r.id === mCircuit[1]);
    if (!route || !canReadRoute(route, u)) return errRes("NOT_FOUND", "Route not found.", requestId);
    if (!canOperateRoute(route, u)) return errRes("FORBIDDEN", "Operator or owner access required.", requestId);
    return jsonRes(200, { ok: true, circuit: resetCircuit(route.id) }, requestId);
  }

  const mCache = path.match(/^\/api\/v1\/routes\/([\w-]+)\/cache\/purge$/);
  if (mCache && method === "POST") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const route = store.db.routes.find((r) => r.id === mCache[1]);
    if (!route || !canReadRoute(route, u)) return errRes("NOT_FOUND", "Route not found.", requestId);
    if (!canOperateRoute(route, u)) return errRes("FORBIDDEN", "Operator or owner access required.", requestId);
    return jsonRes(200, { ok: true, purged: purgeRouteCache(route.id) }, requestId);
  }

  const mHealth = path.match(/^\/api\/v1\/routes\/([\w-]+)\/health-check$/);
  if (mHealth && method === "POST") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const route = store.db.routes.find((r) => r.id === mHealth[1]);
    if (!route || !canReadRoute(route, u)) return errRes("NOT_FOUND", "Route not found.", requestId);
    if (!canOperateRoute(route, u)) return errRes("FORBIDDEN", "Operator or owner access required.", requestId);
    const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
    const tunnel = rt.liveByRoute(routePath);
    const now = Date.now();
    const prev = route.healthState?.status ?? "unknown";
    if (!tunnel || tunnel.ws.readyState !== 1) {
      const next: RouteHealthState = { status: "down", lastStatus: null, latencyMs: null, checkedAt: now };
      route.healthState = next;
      store.flush();
      return jsonRes(200, { health: next, online: false }, requestId);
    }
    const hcPath = route.healthCheck?.path || "/";
    const expected = route.healthCheck?.expectedStatus ?? 200;
    const started = Date.now();
    let next: RouteHealthState;
    try {
      const out = await rt.dispatchToTunnel(tunnel, { requestId: newRequestId(), method: "GET", path: hcPath, headers: { "x-tmin-health-check": "1", host: "localhost" }, wsUpgrade: false }, new Uint8Array(0), { timeoutMs: Math.min(5000, cfg.requestTimeoutMs) });
      next = { status: out.status === expected ? "up" : "down", lastStatus: out.status, latencyMs: Date.now() - started, checkedAt: Date.now() };
    } catch {
      next = { status: "down", lastStatus: 502, latencyMs: Date.now() - started, checkedAt: Date.now() };
    }
    route.healthState = next;
    hub?.emitEvent("health.updated", { routeId: route.id, routePath, health: next }, route.userId);
    if (next.status === "down" && prev !== "down") {
      emitWebhook(store, route.userId, "health.down", { routeId: route.id, routePath, path: hcPath, lastStatus: next.lastStatus });
      pushWorkerNotification(store, route.userId, "health.down", "Upstream health check failed", `Route ${routePath}${hcPath} returned ${next.lastStatus ?? "offline"} (expected ${expected}).`, (ev, d, id) => hub?.emitEvent(ev, d, id ?? null), { routeId: route.id });
    }
    store.flush();
    return jsonRes(200, { health: next, online: true }, requestId);
  }

  // ---- Inspector Bookmarks ----
  if (path === "/api/v1/inspector/bookmarks" && method === "GET") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const routeId = url.searchParams.get("routeId") || url.searchParams.get("route") || "";
    let items = store.db.bookmarks.filter((b) => {
      if (u.role === "admin" || b.userId === u.id) return true;
      const r = store.db.routes.find((x) => x.id === b.routeId);
      return r ? canReadRoute(r, u) : false;
    });
    if (routeId) items = items.filter((b) => b.routeId === routeId);
    return jsonRes(200, { bookmarks: [...items].sort((a, b) => b.createdAt - a.createdAt) }, requestId);
  }
  if (path === "/api/v1/inspector/bookmarks" && method === "POST") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 65536);
    const sourceId = typeof body.inspectorId === "string" ? body.inspectorId : "";
    const src = sourceId ? store.db.inspector.find((x) => {
      if (x.id !== sourceId) return false;
      if (u.role === "admin" || x.userId === u.id) return true;
      const r = store.db.routes.find((rt) => rt.id === x.routeId);
      return r ? canReadRoute(r, u) : false;
    }) : undefined;
    if (sourceId && !src) return errRes("NOT_FOUND", "Source captured request not found.", requestId);
    const routeId = typeof body.routeId === "string" && body.routeId ? body.routeId : (src?.routeId || "");
    if (routeId) {
      const r = store.db.routes.find((x) => x.id === routeId);
      if (!r || !canReadRoute(r, u)) return errRes("NOT_FOUND", "Route not found.", requestId);
    }
    if (store.db.bookmarks.filter((b) => b.userId === u.id).length >= 100) return errRes("CONFLICT", "Maximum 100 bookmarks per account.", requestId);
    const name = typeof body.name === "string" && body.name.trim() ? body.name.trim().slice(0, 80) : (src ? `${src.method} ${src.path}`.slice(0, 80) : "Saved request");
    const reqMethod = typeof body.method === "string" && ALLOWED_METHODS.has(body.method.toUpperCase()) ? body.method.toUpperCase() : (src?.method || "GET");
    const reqPath = typeof body.path === "string" && body.path.startsWith("/") ? body.path.slice(0, 512) : (src?.path || "/");
    const hdrs: Record<string, string> = {};
    if (body.headers && typeof body.headers === "object" && !Array.isArray(body.headers)) {
      for (const [k, v] of Object.entries(body.headers as Record<string, unknown>)) if (typeof v === "string") hdrs[k.toLowerCase().slice(0, 64)] = v.slice(0, 1024);
    } else if (src) {
      for (const [k, v] of Object.entries(src.reqHeaders)) if (v !== "[redacted]") hdrs[k] = v;
    }
    const reqBody = typeof body.body === "string" ? body.body.slice(0, 65536) : (src?.reqPreview || "");
    const bm: InspectorBookmarkRow = { id: newId("bmk"), userId: u.id, routeId, name, method: reqMethod, path: reqPath, headers: hdrs, body: reqBody, createdAt: Date.now(), ...(src ? { sourceInspectorId: src.id } : {}) };
    store.db.bookmarks.push(bm);
    store.flush();
    return jsonRes(201, { bookmark: bm }, requestId);
  }
  const mBmDel = path.match(/^\/api\/v1\/inspector\/bookmarks\/([\w-]+)$/);
  if (mBmDel && method === "DELETE") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const idx = store.db.bookmarks.findIndex((b) => b.id === mBmDel[1] && (u.role === "admin" || b.userId === u.id));
    if (idx < 0) return errRes("NOT_FOUND", "Bookmark not found.", requestId);
    store.db.bookmarks.splice(idx, 1);
    store.flush();
    return jsonRes(200, { ok: true }, requestId);
  }

  // ---- Webhook Deliveries & Retry ----
  const mRetry = path.match(/^\/api\/v1\/webhooks\/([\w-]+)\/deliveries\/([\w-]+)\/retry$/);
  if (mRetry && method === "POST") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const hook = store.db.webhooks.find((w) => w.id === mRetry[1] && w.userId === u.id);
    if (!hook) return errRes("NOT_FOUND", "Webhook not found.", requestId);
    const orig = store.db.webhookDeliveries.find((d) => d.id === mRetry[2] && d.webhookId === hook.id);
    if (!orig) return errRes("NOT_FOUND", "Webhook delivery not found.", requestId);
    const out = await deliverWebhook(store, hook, orig.event, orig.payload);
    return jsonRes(200, { ok: out.status >= 200 && out.status < 300, status: out.status, delivery: out.delivery }, requestId);
  }
  const mDeliv = path.match(/^\/api\/v1\/webhooks\/([\w-]+)\/deliveries$/);
  if (mDeliv && method === "GET") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const hook = store.db.webhooks.find((w) => w.id === mDeliv[1] && w.userId === u.id);
    if (!hook) return errRes("NOT_FOUND", "Webhook not found.", requestId);
    const deliveries = store.db.webhookDeliveries.filter((d) => d.webhookId === hook.id).slice().sort((a, b) => b.at - a.at).slice(0, 20);
    return jsonRes(200, { deliveries }, requestId);
  }

  return null;
}
