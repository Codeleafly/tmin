/**
 * Route collaborators, circuit reset, cache purge, and upstream health-check APIs.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { isRecord, newRequestId, type AppConfig, type ErrorCode } from "../../../../packages/shared/src/index";
import type { Store, RouteRow, UserRow, RouteHealthState } from "../db/store";
import { sendJson, sendError, readJsonBody, clientIp } from "../http";
import { resolveAuth, requireActiveUser, requireScope } from "../auth/context";
import { audit } from "../auth/audit";
import { liveByRoute } from "../tunnels/registry";
import { dispatchToTunnel } from "../tunnels/handler";
import { resetCircuit, purgeRouteCache } from "../gateway/resilience";
import { emitWebhook } from "./webhooks";
import { emitEvent } from "./events";
import { pushNotification } from "./notifications";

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

export async function runRouteHealthCheck(store: Store, cfg: AppConfig, route: RouteRow): Promise<{ health: RouteHealthState; online: boolean }> {
  const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
  const tunnel = liveByRoute(routePath);
  const now = Date.now();
  const prevStatus = route.healthState?.status ?? "unknown";

  if (!tunnel || tunnel.ws.readyState !== 1) {
    const next: RouteHealthState = { status: "down", lastStatus: null, latencyMs: null, checkedAt: now };
    route.healthState = next;
    store.markDirty();
    return { health: next, online: false };
  }

  const hcPath = route.healthCheck?.path || "/";
  const expected = route.healthCheck?.expectedStatus ?? 200;
  const started = Date.now();
  let next: RouteHealthState;
  try {
    const out = await dispatchToTunnel(
      tunnel,
      { requestId: newRequestId(), method: "GET", path: hcPath, headers: { "x-tmin-health-check": "1", host: "localhost" }, wsUpgrade: false },
      Buffer.alloc(0),
      { cfg },
      { userId: route.userId, anonSessionId: null, routeId: route.id },
      { timeoutMs: Math.min(5000, cfg.requestTimeoutMs) },
    );
    const ms = Date.now() - started;
    const up = out.status === expected;
    next = { status: up ? "up" : "down", lastStatus: out.status, latencyMs: ms, checkedAt: Date.now() };
  } catch {
    next = { status: "down", lastStatus: 502, latencyMs: Date.now() - started, checkedAt: Date.now() };
  }

  route.healthState = next;
  store.markDirty();
  emitEvent("health.updated", { routeId: route.id, routePath, health: next }, route.userId);
  if (next.status === "down" && prevStatus !== "down") {
    emitWebhook(store, route.userId, "health.down", { routeId: route.id, routePath, path: hcPath, lastStatus: next.lastStatus });
    pushNotification(
      store,
      route.userId,
      "health.down",
      "Upstream health check failed",
      `Route ${routePath}${hcPath} returned ${next.lastStatus ?? "offline"} (expected ${expected}).`,
      { routeId: route.id },
    );
  }
  return { health: next, online: true };
}

export async function handleCollaborators(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  cfg: AppConfig,
  path: string,
  requestId: string,
): Promise<boolean> {
  const mCollab = path.match(/^\/api\/v1\/routes\/([\w-]+)\/collaborators(?:\/([\w-]+))?$/);
  const mCircuit = path.match(/^\/api\/v1\/routes\/([\w-]+)\/circuit\/reset$/);
  const mCache = path.match(/^\/api\/v1\/routes\/([\w-]+)\/cache\/purge$/);
  const mHealth = path.match(/^\/api\/v1\/routes\/([\w-]+)\/health-check$/);
  if (!mCollab && !mCircuit && !mCache && !mHealth) return false;

  const method = (req.method || "GET").toUpperCase();
  const ip = clientIp(req, cfg.trustProxy);
  const ctx = resolveAuth(store, req);
  let user: ReturnType<typeof requireActiveUser>;
  try {
    user = requireActiveUser(ctx);
    requireScope(ctx, method === "GET" ? "read" : "api");
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as ErrorCode;
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (mCollab) {
    const route = store.db.routes.find((r) => r.id === mCollab[1]);
    if (!route || !canReadRoute(route, user)) {
      sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
      return true;
    }
    const targetUid = mCollab[2];
    if (method === "GET" && !targetUid) {
      sendJson(res, 200, { collaborators: route.collaborators || [] }, requestId);
      return true;
    }
    if (method === "POST" && !targetUid) {
      if (!canManageRoute(route, user)) {
        sendError(res, "FORBIDDEN", "Only route owners or admin collaborators can invite collaborators.", undefined, requestId);
        return true;
      }
      const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
      const roleRaw = isRecord(body) ? body.role : undefined;
      const role = roleRaw === "viewer" || roleRaw === "operator" || roleRaw === "admin" ? roleRaw : "viewer";
      const uname = isRecord(body) && typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
      const uid = isRecord(body) && typeof body.userId === "string" ? body.userId.trim() : "";
      if (!uname && !uid) {
        sendError(res, "BAD_REQUEST", "username or userId is required.", undefined, requestId);
        return true;
      }
      const target = store.db.users.find((u) => (uid ? u.id === uid : u.usernameLower === uname));
      if (!target || target.status !== "active") {
        sendError(res, "NOT_FOUND", "Active user not found.", undefined, requestId);
        return true;
      }
      if (target.id === route.userId) {
        sendError(res, "CONFLICT", "Route owner cannot be added as a collaborator.", undefined, requestId);
        return true;
      }
      const now = Date.now();
      let entry = (route.collaborators || []).find((c) => c.userId === target.id);
      const created = !entry;
      await store.tx(() => {
        if (!Array.isArray(route.collaborators)) route.collaborators = [];
        entry = route.collaborators.find((c) => c.userId === target.id);
        if (entry) {
          entry.role = role;
          entry.username = target.usernameLower;
        } else {
          entry = { userId: target.id, username: target.usernameLower, role, addedAt: now };
          route.collaborators.push(entry);
        }
      });
      const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
      pushNotification(
        store,
        target.id,
        "collaborator.invited",
        "Route collaborator invite",
        `${user.usernameLower} granted you ${role} access on ${routePath}.`,
        { routeId: route.id, role },
      );
      audit(store, { actorId: user.id, actor: user.usernameLower, action: "route.collaborator.add", target: `${route.id}:${target.usernameLower}:${role}`, result: "ok", ip });
      sendJson(res, created ? 201 : 200, { collaborator: entry, collaborators: route.collaborators }, requestId);
      return true;
    }
    if (method === "DELETE" && targetUid) {
      if (!canManageRoute(route, user) && user.id !== targetUid) {
        sendError(res, "FORBIDDEN", "Insufficient permissions to remove collaborator.", undefined, requestId);
        return true;
      }
      const idx = (route.collaborators || []).findIndex((c) => c.userId === targetUid);
      if (idx < 0) {
        sendError(res, "NOT_FOUND", "Collaborator not found.", undefined, requestId);
        return true;
      }
      await store.tx(() => {
        route.collaborators!.splice(idx, 1);
      });
      audit(store, { actorId: user.id, actor: user.usernameLower, action: "route.collaborator.remove", target: `${route.id}:${targetUid}`, result: "ok", ip });
      sendJson(res, 200, { ok: true, collaborators: route.collaborators || [] }, requestId);
      return true;
    }
  }

  if (mCircuit && method === "POST") {
    const route = store.db.routes.find((r) => r.id === mCircuit[1]);
    if (!route || !canReadRoute(route, user)) {
      sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
      return true;
    }
    if (!canOperateRoute(route, user)) {
      sendError(res, "FORBIDDEN", "Operator or owner access required.", undefined, requestId);
      return true;
    }
    const circuit = resetCircuit(route.id);
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "route.circuit.reset", target: route.id, result: "ok", ip });
    sendJson(res, 200, { ok: true, circuit }, requestId);
    return true;
  }

  if (mCache && method === "POST") {
    const route = store.db.routes.find((r) => r.id === mCache[1]);
    if (!route || !canReadRoute(route, user)) {
      sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
      return true;
    }
    if (!canOperateRoute(route, user)) {
      sendError(res, "FORBIDDEN", "Operator or owner access required.", undefined, requestId);
      return true;
    }
    const purged = purgeRouteCache(route.id);
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "route.cache.purge", target: route.id, result: String(purged), ip });
    sendJson(res, 200, { ok: true, purged }, requestId);
    return true;
  }

  if (mHealth && method === "POST") {
    const route = store.db.routes.find((r) => r.id === mHealth[1]);
    if (!route || !canReadRoute(route, user)) {
      sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
      return true;
    }
    if (!canOperateRoute(route, user)) {
      sendError(res, "FORBIDDEN", "Operator or owner access required.", undefined, requestId);
      return true;
    }
    const result = await runRouteHealthCheck(store, cfg, route);
    sendJson(res, 200, result, requestId);
    return true;
  }

  return false;
}
