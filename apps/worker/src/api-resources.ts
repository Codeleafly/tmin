/** Worker REST API handlers for resources, policies, inspector, webhooks, and admin. */
import { routePathFor, publicUrlFor, ALL_SLOTS, isSlot } from "../../../packages/shared/src/routes";
import { formatBytes } from "../../../packages/shared/src/quota";
import { str, email as isValidEmail } from "../../../packages/shared/src/validate";
import { buildOpenApi } from "../../server/src/api/openapi";
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore, RouteRow, WebhookRow } from "./db";
import { newBearerToken, newId, newRequestId, randomBytes } from "./crypto";
import { jsonRes, errRes, readJsonBody, clientIp, resolveAuth, requireUser, requireActiveUser, requireScope, VALID_TOKEN_SCOPES, publicUser, audit, snapshotFor, addUsage } from "./helpers";
import { captureInspectorEntry, validateWebhookUrl, deliverWebhook, emitWebhook, WEBHOOK_EVENTS } from "./policy";
import { safeRoute, validateRouteSlug, allocateRandomSlug, applyRouteSettings } from "./route-controls";
import { handleWorkerAdmin } from "./api-admin";
import { handleWorkerWave2Api, canReadRoute, canOperateRoute, canManageRoute, routeAccessFor } from "./api-analytics";
import type { TunnelHubRuntime } from "./tunnel";
import type { RealtimeHub } from "./api-chat";

const ALLOWED_REPLAY_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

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

function allocateRoute(store: WorkerStore, userId: string, usernameLower: string, slot: number): RouteRow {
  const existing = store.db.routes.find((r) => r.userId === userId && r.slot === slot);
  if (existing) {
    existing.usernameLower = usernameLower;
    return existing;
  }
  const row: RouteRow = { id: newId("rte"), userId, usernameLower, slot, createdAt: Date.now() };
  store.db.routes.push(row);
  return row;
}

export async function handleWorkerApi(
  req: Request,
  store: WorkerStore,
  cfg: WorkerConfig,
  rt: TunnelHubRuntime,
  url: URL,
  requestId: string,
  hub?: RealtimeHub,
): Promise<Response> {
  const path = url.pathname;
  const method = req.method.toUpperCase();
  const ip = clientIp(req);
  const ctx = await resolveAuth(store, req);
  if (ctx.via === "token") store.flush();

  if (method === "GET" && path === "/api/v1/openapi.json") {
    return jsonRes(200, buildOpenApi(cfg.publicBaseUrl), requestId);
  }

  const wave2Res = await handleWorkerWave2Api(req, store, cfg, rt, url, ctx, requestId, hub);
  if (wave2Res) return wave2Res;

  // ---- /api/v1/me* ----
  if (method === "GET" && path === "/api/v1/me") {
    const u = requireUser(ctx);
    requireScope(ctx, "read");
    return jsonRes(200, { user: publicUser(u, cfg), scopes: ctx.via === "token" ? (ctx.scopes || []) : ["session"] }, requestId);
  }
  if (method === "PATCH" && path === "/api/v1/me") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 4096);
    if (typeof body.email !== "string" || !isValidEmail(body.email.trim().toLowerCase())) {
      return errRes("BAD_REQUEST", "Valid email address is required.", requestId);
    }
    const nextEmail = body.email.trim().toLowerCase();
    if (store.db.users.some((x) => x.email === nextEmail && x.id !== u.id)) {
      return errRes("CONFLICT", "An account with this email already exists.", requestId);
    }
    u.email = nextEmail;
    u.updatedAt = Date.now();
    audit(store, { actorId: u.id, actor: u.usernameLower, action: "me.update", target: u.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, { user: publicUser(u, cfg) }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/export") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const live = rt.liveForUser(u.id);
    return jsonRes(200, {
      exportedAt: new Date().toISOString(),
      user: publicUser(u, cfg),
      usage: store.db.usage.filter((x) => x.userId === u.id),
      routes: store.db.routes.filter((r) => r.userId === u.id).map((r) => safeRoute(r, u.usernameLower, cfg.publicBaseUrl, live.some((t) => t.slot === r.slot))),
      tunnels: rt.tunnelListFor(u.id),
      tokens: store.db.tokens.filter((t) => t.userId === u.id).map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, scopes: t.scopes, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt, revokedAt: t.revokedAt })),
      webhooks: store.db.webhooks.filter((w) => w.userId === u.id).map((w) => ({ id: w.id, url: w.url, events: w.events, enabled: w.enabled, createdAt: w.createdAt, lastDeliveryAt: w.lastDeliveryAt, lastStatus: w.lastStatus })),
      inspector: store.db.inspector.filter((x) => x.userId === u.id),
      audit: store.db.audit.filter((a) => a.actorId === u.id).slice(-200),
    }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/logs") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const myRouteIds = new Set(store.db.routes.filter((r) => r.userId === u.id).map((r) => r.id));
    const myTunnelIds = new Set(store.db.tunnels.filter((t) => t.userId === u.id).map((t) => t.id));
    const logs = store.db.requestLogs.filter((l) => myRouteIds.has(l.routeId) || myTunnelIds.has(l.tunnelId)).slice(-100).reverse();
    return jsonRes(200, { logs }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/usage") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    return jsonRes(200, { usage: snapshotFor(store, u, cfg), warnPercent: cfg.usageWarnPercent }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/limits") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    return jsonRes(200, {
      limits: {
        maxTunnels: u.maxTunnels === 0 ? cfg.freeMaxConcurrentTunnels : u.maxTunnels,
        uploadLimit: u.uploadLimit === 0 ? cfg.freeUploadLimitBytes : u.uploadLimit,
        downloadLimit: u.downloadLimit === 0 ? cfg.freeDownloadLimitBytes : u.downloadLimit,
        uploadLimitHuman: formatBytes(u.uploadLimit === 0 ? cfg.freeUploadLimitBytes : Math.max(0, u.uploadLimit)),
        anonymousTtlSeconds: cfg.anonymousTtlSeconds,
      },
    }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/tunnels") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    return jsonRes(200, { tunnels: rt.tunnelListFor(u.id) }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/routes") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const live = rt.liveForUser(u.id);
    const owned = store.db.routes.filter((r) => r.userId === u.id).sort((a, b) => a.slot - b.slot)
      .map((r) => ({ ...safeRoute(r, u.usernameLower, cfg.publicBaseUrl, live.some((t) => t.slot === r.slot)), shared: false, myRole: "owner" }));
    const includeShared = url.searchParams.get("includeShared") === "1";
    const shared = includeShared
      ? store.db.routes
          .filter((r) => r.userId !== u.id && (r.collaborators || []).some((c) => c.userId === u.id))
          .map((r) => {
            const owner = store.db.users.find((x) => x.id === r.userId);
            const ownerName = owner ? owner.usernameLower : r.usernameLower;
            const col = (r.collaborators || []).find((c) => c.userId === u.id);
            const online = rt.liveForUser(r.userId).some((t) => t.slot === r.slot);
            return { ...safeRoute(r, ownerName, cfg.publicBaseUrl, online), shared: true, sharedRole: col?.role || "viewer", myRole: col?.role || "viewer", owner: ownerName };
          })
      : [];
    return jsonRes(200, { routes: [...owned, ...shared], availableSlots: ALL_SLOTS.filter((s) => !owned.some((r) => r.slot === s)) }, requestId);
  }

  // ---- tokens ----
  if (path === "/api/v1/tokens" && (method === "GET" || method === "POST")) {
    const u = requireActiveUser(ctx);
    if (method === "GET") {
      requireScope(ctx, "read");
      const tokens = store.db.tokens.filter((t) => t.userId === u.id && t.revokedAt === null)
        .map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, scopes: t.scopes, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt }));
      return jsonRes(200, { tokens }, requestId);
    }
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 4096);
    const name = typeof body.name === "string" ? body.name.slice(0, 64) || "cli" : "cli";
    const days = typeof body.expiresInDays === "number" ? body.expiresInDays : null;
    if (days !== null && (days < 1 || days > 365)) return errRes("BAD_REQUEST", "expiresInDays must be 1..365.", requestId);
    let scopes = ["tunnel", "api"];
    if (Array.isArray(body.scopes)) {
      const cleaned = [...new Set(body.scopes.filter((s): s is string => typeof s === "string" && VALID_TOKEN_SCOPES.has(s as "tunnel")))];
      if (cleaned.length === 0) return errRes("BAD_REQUEST", "Provide at least one valid scope (tunnel, api, read, admin).", requestId);
      if (cleaned.includes("admin") && u.role !== "admin") return errRes("FORBIDDEN", "Only administrators can create admin-scoped tokens.", requestId);
      scopes = cleaned;
    }
    const { secret, prefix, hash } = await newBearerToken();
    const now = Date.now();
    const row = { id: newId("tok"), userId: u.id, name, prefix, tokenHash: hash, scopes, createdAt: now, expiresAt: days ? now + days * 86400_000 : null, lastUsedAt: null, revokedAt: null };
    store.db.tokens.push(row);
    audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.create", target: row.id, result: "ok", ip });
    store.flush();
    return jsonRes(201, { token: { id: row.id, name: row.name, prefix: row.prefix, scopes: row.scopes, expiresAt: row.expiresAt }, secret, warning: "Store this secret now. It cannot be retrieved again." }, requestId);
  }
  {
    const mRot = path.match(/^\/api\/v1\/tokens\/([\w-]+)\/rotate$/);
    if (mRot && method === "POST") {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const tok = store.db.tokens.find((t) => t.id === mRot[1] && t.userId === u.id);
      if (!tok || tok.revokedAt !== null) return errRes("NOT_FOUND", "Token not found.", requestId);
      const { secret, prefix, hash } = await newBearerToken();
      tok.prefix = prefix; tok.tokenHash = hash; tok.createdAt = Date.now(); tok.lastUsedAt = null;
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.rotate", target: tok.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { token: { id: tok.id, name: tok.name, prefix: tok.prefix, scopes: tok.scopes, expiresAt: tok.expiresAt }, secret, warning: "Store this secret now. It cannot be retrieved again." }, requestId);
    }
    const m = path.match(/^\/api\/v1\/tokens\/([\w-]+)$/);
    if (m && method === "DELETE") {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const tok = store.db.tokens.find((t) => t.id === m[1] && t.userId === u.id);
      if (!tok || tok.revokedAt !== null) return errRes("NOT_FOUND", "Token not found.", requestId);
      tok.revokedAt = Date.now();
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.revoke", target: tok.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
  }

  // ---- tunnels ----
  if (method === "GET" && path === "/api/v1/tunnels") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    return jsonRes(200, { tunnels: rt.tunnelListFor(u.id) }, requestId);
  }
  if (method === "POST" && path === "/api/v1/tunnels") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 4096);
    const slot = typeof body.slot === "number" ? body.slot : 1;
    if (!isSlot(slot)) return errRes("BAD_REQUEST", "slot must be 1..10.", requestId);
    const route = allocateRoute(store, u.id, u.usernameLower, slot);
    audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.ensure", target: route.id, result: "ok", ip });
    store.flush();
    return jsonRes(201, { route: { id: route.id, slot, path: routePathFor(u.usernameLower, slot), publicUrl: publicUrlFor(cfg.publicBaseUrl, u.usernameLower, slot) }, hint: "Now run: tmin http <port> --slot " + slot }, requestId);
  }
  {
    const m = path.match(/^\/api\/v1\/tunnels\/([\w-]+)(\/metrics)?$/);
    if (m) {
      const u = requireActiveUser(ctx);
      requireScope(ctx, method === "GET" ? "read" : "api");
      const meta = store.db.tunnels.find((t) => t.id === m[1] && (u.role === "admin" || t.userId === u.id));
      if (!meta) return errRes("TUNNEL_NOT_FOUND", "Tunnel not found.", requestId);
      const live = rt.liveById(m[1]);
      if (method === "GET") {
        const detail = {
          id: meta.id, routePath: meta.routePath, publicUrl: cfg.publicBaseUrl + meta.routePath, slot: meta.slot, label: meta.label,
          status: live ? "online" : meta.status === "connected" ? "stale" : "offline", anonymous: meta.anon, connectedAt: meta.connectedAt,
          lastSeenAt: live ? live.lastHeartbeat : meta.lastSeenAt, uptimeSeconds: live ? Math.floor((Date.now() - live.connectedAt) / 1000) : null,
          upBytes: live ? live.upBytes : meta.upBytes, downBytes: live ? live.downBytes : meta.downBytes, inFlight: live ? live.inFlight : 0, expiresAt: live ? live.expiresAt : null,
        };
        if (m[2]) {
          const logs = store.db.requestLogs.filter((l) => l.tunnelId === meta.id).slice(-50);
          return jsonRes(200, { metrics: { ...detail, recentRequests: logs.map((l) => ({ at: l.at, method: l.method, path: l.path, status: l.status, ms: l.ms, upBytes: l.upBytes, downBytes: l.downBytes })) } }, requestId);
        }
        return jsonRes(200, { tunnel: detail }, requestId);
      }
      if (method === "DELETE") {
        rt.terminateTunnel(meta.id, "Terminated by owner.");
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "tunnel.terminate", target: meta.id, result: "ok", ip });
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
    }
  }

  // ---- routes + policies + share tokens ----
  if (method === "GET" && path === "/api/v1/routes") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "read");
    const live = rt.liveForUser(u.id);
    const routes = store.db.routes.filter((r) => r.userId === u.id).sort((a, b) => a.slot - b.slot)
      .map((r) => safeRoute(r, u.usernameLower, cfg.publicBaseUrl, live.some((t) => t.slot === r.slot)));
    return jsonRes(200, { routes }, requestId);
  }
  if (method === "POST" && path === "/api/v1/routes") {
    const u = requireActiveUser(ctx);
    requireScope(ctx, "api");
    const body = await readJsonBody(req, 4096);
    const existingRoutes = store.db.routes.filter((r) => r.userId === u.id);
    let slot: number;
    if (body.slot !== undefined) {
      if (typeof body.slot !== "number" || !isSlot(body.slot)) return errRes("BAD_REQUEST", "slot must be 1..10.", requestId);
      slot = body.slot;
    } else if (body.slug !== undefined || body.random === true) {
      const preferred = ALL_SLOTS.filter((s) => s !== 1).find((s) => !existingRoutes.some((r) => r.slot === s));
      const fallback = existingRoutes.some((r) => r.slot === 1) ? undefined : 1;
      const picked = preferred ?? fallback;
      if (!picked) return errRes("ROUTE_CONFLICT", "All 10 route slots are allocated. Release one or specify a slot.", requestId);
      slot = picked;
    } else {
      slot = 1;
    }
    const route = allocateRoute(store, u.id, u.usernameLower, slot);
    if (body.random === true) route.slug = allocateRandomSlug(store, u.id, route.id);
    else if (body.slug !== undefined) route.slug = validateRouteSlug(store, u.id, route.id, body.slug);
    store.flush();
    return jsonRes(201, { route: safeRoute(route, u.usernameLower, cfg.publicBaseUrl, rt.liveForUser(u.id).some((t) => t.slot === route.slot)) }, requestId);
  }
  {
    const mShDel = path.match(/^\/api\/v1\/routes\/([\w-]+)\/share-tokens\/([\w-]+)$/);
    if (mShDel && method === "DELETE") {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const route = store.db.routes.find((r) => r.id === mShDel[1] && canReadRoute(r, u));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      if (!canManageRoute(route, u)) return errRes("FORBIDDEN", "Only route owner or admin collaborator can revoke share tokens.", requestId);
      const list = route.policy?.shareTokens || [];
      const i = list.findIndex((t) => t.id === mShDel[2]);
      if (i < 0) return errRes("NOT_FOUND", "Share token not found.", requestId);
      list.splice(i, 1);
      if (route.policy) route.policy.updatedAt = Date.now();
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.share_revoke", target: `${route.id}:${mShDel[2]}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
    const mSh = path.match(/^\/api\/v1\/routes\/([\w-]+)\/share-tokens$/);
    if (mSh && method === "POST") {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const route = store.db.routes.find((r) => r.id === mSh[1] && canReadRoute(r, u));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      if (!canManageRoute(route, u)) return errRes("FORBIDDEN", "Only route owner or admin collaborator can create share tokens.", requestId);
      const body = await readJsonBody(req, 4096);
      const name = typeof body.name === "string" ? body.name.trim().slice(0, 64) || "share" : "share";
      const days = typeof body.expiresInDays === "number" ? body.expiresInDays : null;
      const secs = typeof body.expiresInSeconds === "number" ? body.expiresInSeconds : null;
      if (days !== null && (days < 1 || days > 365)) return errRes("BAD_REQUEST", "expiresInDays must be 1..365.", requestId);
      if (secs !== null && (secs < 60 || secs > 31_536_000)) return errRes("BAD_REQUEST", "expiresInSeconds must be 60..31536000.", requestId);
      const { secret, prefix, hash } = await newBearerToken();
      const now = Date.now();
      const expiresAt = secs ? now + secs * 1000 : days ? now + days * 86400_000 : null;
      const entry = { id: newId("shr"), name, prefix, hash, createdAt: now, expiresAt };
      if (!route.policy) route.policy = { mode: "share_token", shareTokens: [], updatedAt: now };
      if (!Array.isArray(route.policy.shareTokens)) route.policy.shareTokens = [];
      route.policy.shareTokens.push(entry);
      route.policy.updatedAt = now;
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.share_create", target: `${route.id}:${entry.id}`, result: "ok", ip });
      store.flush();
      return jsonRes(201, { shareToken: { id: entry.id, name: entry.name, prefix: entry.prefix, expiresAt: entry.expiresAt }, secret }, requestId);
    }
    const mPol = path.match(/^\/api\/v1\/routes\/([\w-]+)\/policy$/);
    if (mPol && method === "PATCH") {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const route = store.db.routes.find((r) => r.id === mPol[1] && canReadRoute(r, u));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      const role = routeAccessFor(route, u);
      if (role === "viewer") return errRes("FORBIDDEN", "Viewer collaborators cannot modify route settings.", requestId);
      const body = await readJsonBody(req, 65536);
      if (role === "operator") {
        const allowedOpKeys = new Set(["paused", "offlineMessage", "offlineTitle", "inspectorEnabled"]);
        if (Object.keys(body).some((k) => !allowedOpKeys.has(k))) return errRes("FORBIDDEN", "Operator collaborators can only toggle pause or inspector.", requestId);
      }
      await applyRouteSettings(store, route, body);
      const owner = store.db.users.find((x) => x.id === route.userId);
      const ownerName = owner ? owner.usernameLower : route.usernameLower;
      emitWebhook(store, route.userId, "route.updated", { routeId: route.id, updatedBy: u.usernameLower });
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.policy", target: `${route.id}:${route.policy?.mode}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { route: safeRoute(route, ownerName, cfg.publicBaseUrl, rt.liveForUser(route.userId).some((t) => t.slot === route.slot)) }, requestId);
    }
    const m = path.match(/^\/api\/v1\/routes\/([\w-]+)$/);
    if (m) {
      const u = requireActiveUser(ctx);
      requireScope(ctx, method === "GET" ? "read" : "api");
      const route = store.db.routes.find((r) => r.id === m[1] && (method === "GET" ? canReadRoute(r, u) : (u.role === "admin" || r.userId === u.id)));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      const owner = store.db.users.find((x) => x.id === route.userId);
      const ownerName = owner ? owner.usernameLower : "?";
      if (method === "GET") return jsonRes(200, { route: { ...safeRoute(route, ownerName, cfg.publicBaseUrl, rt.liveForUser(route.userId).some((t) => t.slot === route.slot)), owner: ownerName, myRole: routeAccessFor(route, u) } }, requestId);
      if (method === "DELETE") {
        if (rt.liveForUser(route.userId).some((t) => t.slot === route.slot)) {
          return errRes("ROUTE_CONFLICT", "Route has a live tunnel. Stop the tunnel first, then release the route.", requestId);
        }
        const i = store.db.routes.findIndex((r) => r.id === route.id);
        if (i >= 0) store.db.routes.splice(i, 1);
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.release", target: route.id, result: "ok", ip });
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
    }
  }

  // ---- sessions ----
  if (method === "GET" && path === "/api/v1/sessions") {
    const u = requireUser(ctx);
    const now = Date.now();
    const sessions = store.db.sessions.filter((s) => s.userId === u.id && s.revokedAt === null && s.expiresAt > now)
      .map((s) => ({ id: s.id, createdAt: s.createdAt, expiresAt: s.expiresAt, ip: s.ip, ua: s.ua }));
    return jsonRes(200, { sessions }, requestId);
  }
  {
    const m = path.match(/^\/api\/v1\/sessions\/([\w-]+)$/);
    if (m && method === "DELETE") {
      const u = requireUser(ctx);
      const s = store.db.sessions.find((x) => x.id === m[1] && x.userId === u.id);
      if (!s) return errRes("NOT_FOUND", "Session not found.", requestId);
      s.revokedAt = Date.now();
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "session.revoke", target: s.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
  }

  // ---- inspector ----
  if (path.startsWith("/api/v1/inspector")) {
    const u = requireActiveUser(ctx);
    requireScope(ctx, method === "GET" ? "read" : "api");
    if (path === "/api/v1/inspector/export" && method === "GET") {
      const routeId = url.searchParams.get("routeId") || "";
      let items = store.db.inspector.filter((x) => {
        if (u.role === "admin" || x.userId === u.id) return true;
        const r = store.db.routes.find((rt) => rt.id === x.routeId);
        return r ? canReadRoute(r, u) : false;
      });
      if (routeId) items = items.filter((x) => x.routeId === routeId);
      items = [...items].sort((a, b) => b.at - a.at).slice(0, 200);
      const base = cfg.publicBaseUrl.replace(/\/$/, "");
      const entries = items.map((x) => ({
        startedDateTime: new Date(x.at).toISOString(),
        time: x.ms,
        request: {
          method: x.method, url: `${base}${x.path}`, httpVersion: "HTTP/1.1",
          headers: Object.entries(x.reqHeaders).map(([name, value]) => ({ name, value })),
          queryString: [], headersSize: -1, bodySize: x.upBytes,
          ...(x.reqPreview ? { postData: { mimeType: x.reqHeaders["content-type"] || "text/plain", text: x.reqPreview } } : {}),
        },
        response: {
          status: x.status, statusText: "", httpVersion: "HTTP/1.1",
          headers: Object.entries(x.resHeaders).map(([name, value]) => ({ name, value })),
          content: { size: x.downBytes, mimeType: x.resHeaders["content-type"] || "text/plain", text: x.resPreview },
          headersSize: -1, bodySize: x.downBytes,
        },
        cache: {},
        timings: { send: 0, wait: x.ms, receive: 0 },
      }));
      return new Response(JSON.stringify({ log: { version: "1.2", creator: { name: "tmin", version: "1.0.1" }, entries } }, null, 2), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8", "content-disposition": 'attachment; filename="tmin-inspector.har"', "x-request-id": requestId, "cache-control": "no-store" },
      });
    }
    if (path === "/api/v1/inspector/requests" && method === "GET") {
      const routeId = url.searchParams.get("routeId") || url.searchParams.get("route") || "";
      const tunnelId = url.searchParams.get("tunnelId") || "";
      const mFilter = (url.searchParams.get("method") || "").toUpperCase();
      const statusRaw = url.searchParams.get("status") || "";
      const search = (url.searchParams.get("q") || url.searchParams.get("search") || "").toLowerCase();
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      let items = store.db.inspector.filter((x) => {
        if (u.role === "admin" || x.userId === u.id) return true;
        const r = store.db.routes.find((rt) => rt.id === x.routeId);
        return r ? canReadRoute(r, u) : false;
      });
      if (routeId) items = items.filter((x) => x.routeId === routeId);
      if (tunnelId) items = items.filter((x) => x.tunnelId === tunnelId);
      if (mFilter) items = items.filter((x) => x.method === mFilter);
      if (statusRaw) items = items.filter((x) => matchesStatusFilter(x.status, statusRaw));
      if (search) items = items.filter((x) => x.path.toLowerCase().includes(search) || x.requestId.toLowerCase().includes(search) || x.method.toLowerCase().includes(search) || x.reqPreview.toLowerCase().includes(search) || x.resPreview.toLowerCase().includes(search));
      return jsonRes(200, { requests: [...items].sort((a, b) => b.at - a.at).slice(0, limit) }, requestId);
    }
    if (path === "/api/v1/inspector/requests" && method === "DELETE") {
      const routeId = url.searchParams.get("routeId") || url.searchParams.get("route") || "";
      store.db.inspector = store.db.inspector.filter((x) => x.userId !== u.id || (routeId && x.routeId !== routeId));
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
    const m = path.match(/^\/api\/v1\/inspector\/requests\/([\w-]+)(\/replay|\/pin)?$/);
    if (m) {
      const row = store.db.inspector.find((x) => {
        if (x.id !== m[1]) return false;
        if (u.role === "admin" || x.userId === u.id) return true;
        const r = store.db.routes.find((rt) => rt.id === x.routeId);
        return r ? canReadRoute(r, u) : false;
      });
      if (!row) return errRes("NOT_FOUND", "Captured request not found.", requestId);
      if (method === "GET" && !m[2]) return jsonRes(200, { request: row }, requestId);
      if (method === "POST" && m[2] === "/pin") {
        const route = store.db.routes.find((r) => r.id === row.routeId);
        if (route && !canOperateRoute(route, u)) return errRes("FORBIDDEN", "Operator or owner access required.", requestId);
        const body = await readJsonBody(req, 1024);
        row.pinned = typeof body.pinned === "boolean" ? body.pinned : !row.pinned;
        store.flush();
        return jsonRes(200, { request: row }, requestId);
      }
      if (method === "POST" && m[2] === "/replay") {
        const route = store.db.routes.find((r) => r.id === row.routeId);
        if (!route) return errRes("NOT_FOUND", "Route no longer exists.", requestId);
        if (!canOperateRoute(route, u)) return errRes("FORBIDDEN", "Operator or owner access required to replay requests.", requestId);
        const overrides = await readJsonBody(req, 65536);
        const repMethod = typeof overrides.method === "string" ? overrides.method.trim().toUpperCase() : row.method;
        if (!ALLOWED_REPLAY_METHODS.has(repMethod)) return errRes("BAD_REQUEST", `Method ${repMethod} not supported.`, requestId);
        const repPath = typeof overrides.path === "string" ? (overrides.path.trim().startsWith("/") ? overrides.path.trim().slice(0, 512) : `/${overrides.path.trim().slice(0, 511)}`) : row.path;
        const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
        const tunnel = rt.liveByRoute(routePath);
        if (!tunnel) return errRes("ROUTE_OFFLINE", "No live tunnel connected on this route to replay.", requestId);
        const replayRid = newRequestId();
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(row.reqHeaders)) if (v !== "[redacted]") headers[k] = v;
        if (overrides.headers && typeof overrides.headers === "object" && !Array.isArray(overrides.headers)) {
          for (const [k, v] of Object.entries(overrides.headers as Record<string, unknown>)) {
            const lk = k.trim().toLowerCase();
            if (/^[a-z0-9-]+$/.test(lk) && lk !== "host" && lk !== "content-length" && typeof v === "string") headers[lk] = v.replace(/[\r\n]/g, "").slice(0, 1024);
          }
        }
        headers["x-request-id"] = replayRid;
        headers["x-tmin-replay"] = row.requestId;
        const bodyStr = typeof overrides.body === "string" ? overrides.body : (row.reqPreview && !row.reqPreview.startsWith("[binary ") ? row.reqPreview : "");
        const body = bodyStr ? new TextEncoder().encode(bodyStr) : new Uint8Array(0);
        const started = Date.now();
        const out = await rt.dispatchToTunnel(tunnel, { requestId: replayRid, method: repMethod, path: repPath, headers, wsUpgrade: false }, body, { timeoutMs: route.timeoutMs, maxBodyBytes: route.maxBodyBytes });
        const durationMs = Date.now() - started;
        const bodyPreview = new TextDecoder().decode(out.body.subarray(0, cfg.inspectorMaxBodyBytes));
        addUsage(store, route.userId, body.byteLength, out.body.byteLength);
        captureInspectorEntry(store, cfg, route, {
          requestId: replayRid, tunnelId: tunnel.id, method: repMethod, path: repPath, status: out.status,
          ms: durationMs, clientIp: "replay", reqHeaders: headers, resHeaders: out.headers,
          reqBody: body, resBody: out.body, upBytes: body.byteLength, downBytes: out.body.byteLength,
        });
        store.flush();
        return jsonRes(200, {
          replayed: { requestId: replayRid, status: out.status, ms: durationMs, downBytes: out.body.byteLength, preview: bodyPreview },
          replay: { requestId: replayRid, status: out.status, headers: out.headers, bodyPreview, durationMs, origStatus: row.status, bodyChanged: bodyPreview !== row.resPreview },
        }, requestId);
      }
    }
  }

  // ---- webhooks ----
  if (path.startsWith("/api/v1/webhooks")) {
    const u = requireActiveUser(ctx);
    requireScope(ctx, method === "GET" ? "read" : "api");
    if (path === "/api/v1/webhooks" && method === "GET") {
      return jsonRes(200, {
        webhooks: store.db.webhooks.filter((w) => w.userId === u.id).map((w) => ({
          id: w.id, url: w.url, events: w.events, enabled: w.enabled, secretPrefix: w.secret.slice(0, 8) + "…", createdAt: w.createdAt, lastDeliveryAt: w.lastDeliveryAt, lastStatus: w.lastStatus,
        })),
      }, requestId);
    }
    if (path === "/api/v1/webhooks" && method === "POST") {
      const body = await readJsonBody(req, 4096);
      if (!str(body.url, 512)) return errRes("BAD_REQUEST", "url is required.", requestId);
      const v = validateWebhookUrl(String(body.url).trim(), cfg.webhookAllowPrivate);
      if (!v.ok) return errRes("BAD_REQUEST", v.message, requestId);
      if (store.db.webhooks.filter((w) => w.userId === u.id).length >= 10) return errRes("CONFLICT", "Maximum 10 webhooks per account.", requestId);
      const rawEvents = Array.isArray(body.events) ? body.events.filter((e): e is string => typeof e === "string" && WEBHOOK_EVENTS.has(e)) : [];
      const events = rawEvents.length ? rawEvents : ["tunnel.online", "tunnel.offline", "quota.exceeded"];
      let sec = "whsec_";
      for (const b of randomBytes(20)) sec += b.toString(16).padStart(2, "0");
      const row: WebhookRow = { id: newId("whk"), userId: u.id, url: v.url, events, secret: sec, enabled: true, createdAt: Date.now(), lastDeliveryAt: null, lastStatus: null };
      store.db.webhooks.push(row);
      store.flush();
      return jsonRes(201, { webhook: { id: row.id, url: row.url, events: row.events, enabled: row.enabled, createdAt: row.createdAt }, secret: sec, warning: "Store this signing secret now." }, requestId);
    }
    const m = path.match(/^\/api\/v1\/webhooks\/([\w-]+)(\/test)?$/);
    if (m) {
      const hook = store.db.webhooks.find((w) => w.id === m[1] && w.userId === u.id);
      if (!hook) return errRes("NOT_FOUND", "Webhook not found.", requestId);
      if (method === "DELETE" && !m[2]) {
        const i = store.db.webhooks.findIndex((w) => w.id === hook.id);
        if (i >= 0) store.db.webhooks.splice(i, 1);
        store.db.webhookDeliveries = store.db.webhookDeliveries.filter((d) => d.webhookId !== hook.id);
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
      if (method === "POST" && m[2] === "/test") {
        const out = await deliverWebhook(store, hook, "webhook.test", { user: u.usernameLower });
        return jsonRes(200, { ok: out.status >= 200 && out.status < 300, status: out.status, delivery: out.delivery }, requestId);
      }
    }
  }

  // ---- admin ----
  const adminRes = await handleWorkerAdmin(req, store, cfg, rt, url, ctx, requestId, hub);
  if (adminRes) return adminRes;

  return errRes("NOT_FOUND", "Unknown API endpoint.", requestId);
}
