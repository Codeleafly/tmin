import type { IncomingMessage, ServerResponse } from "node:http";
import { isRecord, newId, routePathFor, publicUrlFor, formatBytes, ALL_SLOTS, isSlot, email as isValidEmail, type AppConfig, type ErrorCode } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { sendJson, sendError, readJsonBody, clientIp } from "../http";
import { resolveAuth, requireUser, requireActiveUser, requireScope, VALID_TOKEN_SCOPES } from "../auth/context";
import { publicUser } from "../auth/users";
import { newBearerToken } from "../auth/secrets";
import { audit } from "../auth/audit";
import { snapshotFor } from "../usage";
import { liveForUser, liveById, unregisterLive } from "../tunnels/registry";
import { allocateRoute, routesForUser } from "../tunnels/routes";
import { safeRouteView, applyRouteSettings, validateRouteSlug, allocateRandomSlug } from "./routeSettings";
import { canReadRoute, canManageRoute, routeAccessFor } from "./collaborators";
import { emitWebhook } from "./webhooks";

function sendErr(res: ServerResponse, e: unknown, requestId: string): void {
  const code = ((e as { code?: string }).code || "INTERNAL_ERROR") as ErrorCode;
  sendError(res, code, (e as Error).message || "Request failed.", undefined, requestId);
}

export async function handleApi(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  cfg: AppConfig,
  path: string,
  requestId: string,
): Promise<boolean> {
  const method = (req.method || "GET").toUpperCase();
  const ip = clientIp(req, cfg.trustProxy);
  const ctx = resolveAuth(store, req);
  const base = cfg.publicBaseUrl.replace(/\/$/, "");

  // ---- current account (allowed while pending so /pending works) ----
  if (method === "GET" && path === "/api/v1/me") {
    try {
      const u = requireUser(ctx);
      requireScope(ctx, "read");
      sendJson(res, 200, { user: publicUser(u, cfg), scopes: ctx.via === "token" ? (ctx.scopes || []) : ["session"] }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "PATCH" && path === "/api/v1/me") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
      if (!isRecord(body) || typeof body.email !== "string" || !isValidEmail(body.email.trim().toLowerCase())) {
        sendError(res, "BAD_REQUEST", "Valid email address is required.", undefined, requestId);
        return true;
      }
      const nextEmail = body.email.trim().toLowerCase();
      if (store.db.users.some((x) => x.email === nextEmail && x.id !== u.id)) {
        sendError(res, "CONFLICT", "An account with this email already exists.", undefined, requestId);
        return true;
      }
      await store.tx(() => {
        u.email = nextEmail;
        u.updatedAt = Date.now();
      });
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "me.update", target: u.id, result: "ok", ip });
      sendJson(res, 200, { user: publicUser(u, cfg) }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/export") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      const live = liveForUser(u.id);
      const payload = {
        exportedAt: new Date().toISOString(),
        user: publicUser(u, cfg),
        usage: store.db.usage.filter((x) => x.userId === u.id),
        routes: routesForUser(store, u.id).map((r) => safeRouteView(r, u.usernameLower, base, live.some((t) => t.slot === r.slot))),
        tunnels: tunnelListFor(store, u.id, base),
        tokens: store.db.tokens
          .filter((t) => t.userId === u.id)
          .map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, scopes: t.scopes, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt, revokedAt: t.revokedAt })),
        webhooks: store.db.webhooks
          .filter((w) => w.userId === u.id)
          .map((w) => ({ id: w.id, url: w.url, events: w.events, enabled: w.enabled, createdAt: w.createdAt, lastDeliveryAt: w.lastDeliveryAt, lastStatus: w.lastStatus })),
        inspector: store.db.inspector.filter((x) => x.userId === u.id),
        audit: store.db.audit.filter((a) => a.actorId === u.id).slice(-200),
      };
      sendJson(res, 200, payload, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/logs") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      const myRouteIds = new Set(routesForUser(store, u.id).map((r) => r.id));
      const myTunnelIds = new Set(store.db.tunnels.filter((t) => t.userId === u.id).map((t) => t.id));
      const logs = store.db.requestLogs
        .filter((l) => myRouteIds.has(l.routeId) || myTunnelIds.has(l.tunnelId))
        .slice(-100)
        .reverse();
      sendJson(res, 200, { logs }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/usage") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      const snap = snapshotFor(store, u, cfg);
      sendJson(res, 200, { usage: snap, warnPercent: cfg.usageWarnPercent }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/limits") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      sendJson(res, 200, {
        limits: {
          maxTunnels: u.maxTunnels === 0 ? cfg.freeMaxConcurrentTunnels : u.maxTunnels,
          uploadLimit: u.uploadLimit === 0 ? cfg.freeUploadLimitBytes : u.uploadLimit,
          downloadLimit: u.downloadLimit === 0 ? cfg.freeDownloadLimitBytes : u.downloadLimit,
          uploadLimitHuman: formatBytes(u.uploadLimit === 0 ? cfg.freeUploadLimitBytes : Math.max(0, u.uploadLimit)),
          anonymousTtlSeconds: cfg.anonymousTtlSeconds,
        },
      }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/tunnels") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      sendJson(res, 200, { tunnels: tunnelListFor(store, u.id, base) }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "GET" && path === "/api/v1/me/routes") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      const live = liveForUser(u.id);
      const ownedRows = routesForUser(store, u.id);
      const owned = ownedRows.map((r) => ({
        ...safeRouteView(r, u.usernameLower, base, live.some((t) => t.slot === r.slot)),
        shared: false,
        myRole: "owner",
      }));
      const includeShared = (req.url || "").includes("includeShared=1");
      const shared = includeShared
        ? store.db.routes
            .filter((r) => r.userId !== u.id && (r.collaborators || []).some((c) => c.userId === u.id))
            .map((r) => {
              const owner = store.db.users.find((x) => x.id === r.userId);
              const ownerName = owner ? owner.usernameLower : r.usernameLower;
              const col = (r.collaborators || []).find((c) => c.userId === u.id);
              const online = liveForUser(r.userId).some((t) => t.slot === r.slot);
              return { ...safeRouteView(r, ownerName, base, online), shared: true, sharedRole: col?.role || "viewer", myRole: col?.role || "viewer", owner: ownerName };
            })
        : [];
      sendJson(res, 200, { routes: [...owned, ...shared], availableSlots: ALL_SLOTS.filter((s) => !ownedRows.some((r) => r.slot === s)) }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }

  // ---- tokens ----
  if (path === "/api/v1/tokens" && (method === "GET" || method === "POST")) {
    try {
      const u = requireActiveUser(ctx);
      if (method === "GET") {
        requireScope(ctx, "read");
        const tokens = store.db.tokens
          .filter((t) => t.userId === u.id && t.revokedAt === null)
          .map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, scopes: t.scopes, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt }));
        sendJson(res, 200, { tokens }, requestId);
        return true;
      }
      requireScope(ctx, "api");
      const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
      const name = isRecord(body) && typeof body.name === "string" ? body.name.slice(0, 64) : "cli";
      const days = isRecord(body) && typeof body.expiresInDays === "number" ? body.expiresInDays : null;
      if (days !== null && (days < 1 || days > 365)) {
        sendError(res, "BAD_REQUEST", "expiresInDays must be 1..365.", undefined, requestId);
        return true;
      }
      let scopes = ["tunnel", "api"];
      if (isRecord(body) && Array.isArray(body.scopes)) {
        const cleaned = [...new Set(body.scopes.filter((s): s is string => typeof s === "string" && VALID_TOKEN_SCOPES.has(s as "tunnel")))];
        if (cleaned.length === 0) {
          sendError(res, "BAD_REQUEST", "Provide at least one valid scope (tunnel, api, read, admin).", undefined, requestId);
          return true;
        }
        if (cleaned.includes("admin") && u.role !== "admin") {
          sendError(res, "FORBIDDEN", "Only administrators can create admin-scoped tokens.", undefined, requestId);
          return true;
        }
        scopes = cleaned;
      }
      const { secret, prefix, hash } = newBearerToken();
      const now = Date.now();
      const row = {
        id: newId("tok"),
        userId: u.id,
        name: name || "cli",
        prefix,
        tokenHash: hash,
        scopes,
        createdAt: now,
        expiresAt: days ? now + days * 86400_000 : null,
        lastUsedAt: null as number | null,
        revokedAt: null as number | null,
      };
      await store.tx(() => {
        store.db.tokens.push(row);
      });
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.create", target: row.id, result: "ok", ip });
      sendJson(res, 201, {
        token: { id: row.id, name: row.name, prefix: row.prefix, scopes: row.scopes, expiresAt: row.expiresAt },
        secret,
        warning: "Store this secret now. It cannot be retrieved again.",
      }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  {
    const mRot = path.match(/^\/api\/v1\/tokens\/([\w-]+)\/rotate$/);
    if (mRot && method === "POST") {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, "api");
        const tok = store.db.tokens.find((t) => t.id === mRot[1] && t.userId === u.id);
        if (!tok || tok.revokedAt !== null) {
          sendError(res, "NOT_FOUND", "Token not found.", undefined, requestId);
          return true;
        }
        const { secret, prefix, hash } = newBearerToken();
        const now = Date.now();
        await store.tx(() => {
          tok.prefix = prefix;
          tok.tokenHash = hash;
          tok.createdAt = now;
          tok.lastUsedAt = null;
        });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.rotate", target: tok.id, result: "ok", ip });
        sendJson(res, 200, {
          token: { id: tok.id, name: tok.name, prefix: tok.prefix, scopes: tok.scopes, expiresAt: tok.expiresAt },
          secret,
          warning: "Store this secret now. It cannot be retrieved again.",
        }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }

    const m = path.match(/^\/api\/v1\/tokens\/([\w-]+)$/);
    if (m && method === "DELETE") {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, "api");
        const tok = store.db.tokens.find((t) => t.id === m[1] && t.userId === u.id);
        if (!tok || tok.revokedAt !== null) {
          sendError(res, "NOT_FOUND", "Token not found.", undefined, requestId);
          return true;
        }
        await store.tx(() => {
          tok.revokedAt = Date.now();
        });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.revoke", target: tok.id, result: "ok", ip });
        sendJson(res, 200, { ok: true }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }
  }

  // ---- tunnels ----
  if (method === "GET" && path === "/api/v1/tunnels") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      sendJson(res, 200, { tunnels: tunnelListFor(store, u.id, base) }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "POST" && path === "/api/v1/tunnels") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
      const slot = isRecord(body) && typeof body.slot === "number" ? body.slot : 1;
      if (!isSlot(slot)) {
        sendError(res, "BAD_REQUEST", "slot must be 1..10.", undefined, requestId);
        return true;
      }
      const route = await allocateRoute(store, u.id, u.usernameLower, slot);
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.ensure", target: route.id, result: "ok", ip });
      sendJson(res, 201, {
        route: { id: route.id, slot, path: routePathFor(u.usernameLower, slot), publicUrl: publicUrlFor(base, u.usernameLower, slot) },
        hint: "Now run: tmin http <port> --slot " + slot,
      }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  {
    const m = path.match(/^\/api\/v1\/tunnels\/([\w-]+)(\/metrics)?$/);
    if (m) {
      const id = m[1];
      const wantMetrics = !!m[2];
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, method === "GET" ? "read" : "api");
        const meta = store.db.tunnels.find((t) => t.id === id && (u.role === "admin" || t.userId === u.id));
        if (!meta) {
          sendError(res, "TUNNEL_NOT_FOUND", "Tunnel not found.", undefined, requestId);
          return true;
        }
        const live = liveById(id);
        if (method === "GET") {
          const detail = {
            id: meta.id,
            routePath: meta.routePath,
            publicUrl: base + meta.routePath,
            slot: meta.slot,
            label: meta.label,
            status: live ? "online" : meta.status === "connected" ? "stale" : "offline",
            anonymous: meta.anon,
            connectedAt: meta.connectedAt,
            lastSeenAt: live ? live.lastHeartbeat : meta.lastSeenAt,
            uptimeSeconds: live ? Math.floor((Date.now() - live.connectedAt) / 1000) : null,
            upBytes: live ? live.upBytes : meta.upBytes,
            downBytes: live ? live.downBytes : meta.downBytes,
            inFlight: live ? live.inFlight : 0,
            expiresAt: live ? live.expiresAt : null,
          };
          if (wantMetrics) {
            const logs = store.db.requestLogs.filter((l) => l.tunnelId === id).slice(-50);
            sendJson(res, 200, { metrics: { ...detail, recentRequests: logs.map((l) => ({ at: l.at, method: l.method, path: l.path, status: l.status, ms: l.ms, upBytes: l.upBytes, downBytes: l.downBytes })) } }, requestId);
          } else {
            sendJson(res, 200, { tunnel: detail }, requestId);
          }
          return true;
        }
        if (method === "DELETE") {
          if (live) {
            try {
              live.ws.send(JSON.stringify({ type: "shutdown", reason: "Terminated by owner.", reconnectMs: 0 }));
              live.ws.close(1000, "terminated");
            } catch {
              undefined;
            }
            unregisterLive(live.id);
          }
          await store.tx(() => {
            meta.status = "closed";
            meta.closedAt = Date.now();
          });
          audit(store, { actorId: u.id, actor: u.usernameLower, action: "tunnel.terminate", target: id, result: "ok", ip });
          sendJson(res, 200, { ok: true }, requestId);
          return true;
        }
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }
  }

  // ---- routes + route policy / share tokens / headers / inspector toggle ----
  if (method === "GET" && path === "/api/v1/routes") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "read");
      const live = liveForUser(u.id);
      const routes = routesForUser(store, u.id).map((r) =>
        safeRouteView(r, u.usernameLower, base, live.some((t) => t.slot === r.slot)),
      );
      sendJson(res, 200, { routes }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  if (method === "POST" && path === "/api/v1/routes") {
    try {
      const u = requireActiveUser(ctx);
      requireScope(ctx, "api");
      const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
      const existingRoutes = routesForUser(store, u.id);
      let slot: number;
      if (isRecord(body) && body.slot !== undefined) {
        if (typeof body.slot !== "number" || !isSlot(body.slot)) {
          sendError(res, "BAD_REQUEST", "slot must be 1..10.", undefined, requestId);
          return true;
        }
        slot = body.slot;
      } else if (isRecord(body) && (body.slug !== undefined || body.random === true)) {
        const preferred = ALL_SLOTS.filter((s) => s !== 1).find((s) => !existingRoutes.some((r) => r.slot === s));
        const fallback = existingRoutes.some((r) => r.slot === 1) ? undefined : 1;
        const picked = preferred ?? fallback;
        if (!picked) {
          sendError(res, "ROUTE_CONFLICT", "All 10 route slots are allocated. Release one or specify a slot.", undefined, requestId);
          return true;
        }
        slot = picked;
      } else {
        slot = 1;
      }
      const route = await allocateRoute(store, u.id, u.usernameLower, slot);
      if (isRecord(body) && body.random === true) {
        await store.tx(() => {
          route.slug = allocateRandomSlug(store, u.id, route.id);
        });
      } else if (isRecord(body) && body.slug !== undefined) {
        await store.tx(() => {
          route.slug = validateRouteSlug(store, u.id, route.id, body.slug);
        });
      }
      sendJson(res, 201, { route: safeRouteView(route, u.usernameLower, base, liveForUser(u.id).some((t) => t.slot === route.slot)) }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  {
    const mShareDel = path.match(/^\/api\/v1\/routes\/([\w-]+)\/share-tokens\/([\w-]+)$/);
    if (mShareDel && method === "DELETE") {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, "api");
        const route = store.db.routes.find((r) => r.id === mShareDel[1] && canReadRoute(r, u));
        if (!route) {
          sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
          return true;
        }
        if (!canManageRoute(route, u)) {
          sendError(res, "FORBIDDEN", "Only route owner or admin collaborator can revoke share tokens.", undefined, requestId);
          return true;
        }
        const list = route.policy?.shareTokens || [];
        const idx = list.findIndex((t) => t.id === mShareDel[2]);
        if (idx < 0) {
          sendError(res, "NOT_FOUND", "Share token not found.", undefined, requestId);
          return true;
        }
        await store.tx(() => {
          list.splice(idx, 1);
          if (route.policy) route.policy.updatedAt = Date.now();
        });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.share_revoke", target: `${route.id}:${mShareDel[2]}`, result: "ok", ip });
        sendJson(res, 200, { ok: true }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }

    const mShare = path.match(/^\/api\/v1\/routes\/([\w-]+)\/share-tokens$/);
    if (mShare && method === "POST") {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, "api");
        const route = store.db.routes.find((r) => r.id === mShare[1] && canReadRoute(r, u));
        if (!route) {
          sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
          return true;
        }
        if (!canManageRoute(route, u)) {
          sendError(res, "FORBIDDEN", "Only route owner or admin collaborator can create share tokens.", undefined, requestId);
          return true;
        }
        const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
        const name = isRecord(body) && typeof body.name === "string" ? body.name.trim().slice(0, 64) || "share" : "share";
        const days = isRecord(body) && typeof body.expiresInDays === "number" ? body.expiresInDays : null;
        const secs = isRecord(body) && typeof body.expiresInSeconds === "number" ? body.expiresInSeconds : null;
        if (days !== null && (days < 1 || days > 365)) {
          sendError(res, "BAD_REQUEST", "expiresInDays must be 1..365.", undefined, requestId);
          return true;
        }
        if (secs !== null && (secs < 60 || secs > 31_536_000)) {
          sendError(res, "BAD_REQUEST", "expiresInSeconds must be 60..31536000.", undefined, requestId);
          return true;
        }
        const { secret, prefix, hash } = newBearerToken();
        const now = Date.now();
        const expiresAt = secs ? now + secs * 1000 : days ? now + days * 86400_000 : null;
        const entry = {
          id: newId("shr"),
          name,
          prefix,
          hash,
          createdAt: now,
          expiresAt,
        };
        await store.tx(() => {
          if (!route.policy) route.policy = { mode: "share_token", shareTokens: [], updatedAt: now };
          if (!Array.isArray(route.policy.shareTokens)) route.policy.shareTokens = [];
          route.policy.shareTokens.push(entry);
          route.policy.updatedAt = now;
        });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.share_create", target: `${route.id}:${entry.id}`, result: "ok", ip });
        sendJson(res, 201, { shareToken: { id: entry.id, name: entry.name, prefix: entry.prefix, expiresAt: entry.expiresAt }, secret }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }

    const mPol = path.match(/^\/api\/v1\/routes\/([\w-]+)\/policy$/);
    if (mPol && method === "PATCH") {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, "api");
        const route = store.db.routes.find((r) => r.id === mPol[1] && canReadRoute(r, u));
        if (!route) {
          sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
          return true;
        }
        const role = routeAccessFor(route, u);
        if (role === "viewer") {
          sendError(res, "FORBIDDEN", "Viewer collaborators cannot modify route settings.", undefined, requestId);
          return true;
        }
        const body = (await readJsonBody(req, 65536)) as Record<string, unknown>;
        if (!isRecord(body)) {
          sendError(res, "BAD_REQUEST", "Invalid JSON body.", undefined, requestId);
          return true;
        }
        if (role === "operator") {
          const allowedOpKeys = new Set(["paused", "offlineMessage", "offlineTitle", "inspectorEnabled"]);
          if (Object.keys(body).some((k) => !allowedOpKeys.has(k))) {
            sendError(res, "FORBIDDEN", "Operator collaborators can only toggle pause or inspector.", undefined, requestId);
            return true;
          }
        }
        await store.tx(() => {
          applyRouteSettings(store, route, body);
        });
        const owner = store.db.users.find((x) => x.id === route.userId);
        const ownerName = owner ? owner.usernameLower : route.usernameLower;
        emitWebhook(store, route.userId, "route.updated", { routeId: route.id, updatedBy: u.usernameLower });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.policy", target: `${route.id}:${route.policy?.mode}`, result: "ok", ip });
        sendJson(res, 200, { route: safeRouteView(route, ownerName, base, liveForUser(route.userId).some((t) => t.slot === route.slot)) }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }

    const m = path.match(/^\/api\/v1\/routes\/([\w-]+)$/);
    if (m) {
      try {
        const u = requireActiveUser(ctx);
        requireScope(ctx, method === "GET" ? "read" : "api");
        const route = store.db.routes.find((r) => r.id === m[1] && (method === "GET" ? canReadRoute(r, u) : (u.role === "admin" || r.userId === u.id)));
        if (!route) {
          sendError(res, "NOT_FOUND", "Route not found.", undefined, requestId);
          return true;
        }
        const owner = store.db.users.find((x) => x.id === route.userId);
        const ownerName = owner ? owner.usernameLower : "?";
        if (method === "GET") {
          sendJson(res, 200, { route: { ...safeRouteView(route, ownerName, base, liveForUser(route.userId).some((t) => t.slot === route.slot)), owner: ownerName, myRole: routeAccessFor(route, u) } }, requestId);
          return true;
        }
        if (method === "DELETE") {
          const live = liveForUser(route.userId).find((t) => t.slot === route.slot);
          if (live) {
            sendError(res, "ROUTE_CONFLICT", "Route has a live tunnel. Stop the tunnel first, then release the route.", undefined, requestId);
            return true;
          }
          await store.tx(() => {
            const i = store.db.routes.findIndex((r) => r.id === route.id);
            if (i >= 0) store.db.routes.splice(i, 1);
          });
          audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.release", target: route.id, result: "ok", ip });
          sendJson(res, 200, { ok: true }, requestId);
          return true;
        }
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }
  }

  // ---- sessions (allowed for logged-in pending users too) ----
  if (method === "GET" && path === "/api/v1/sessions") {
    try {
      const u = requireUser(ctx);
      const now = Date.now();
      const sessions = store.db.sessions
        .filter((s) => s.userId === u.id && s.revokedAt === null && s.expiresAt > now)
        .map((s) => ({ id: s.id, createdAt: s.createdAt, expiresAt: s.expiresAt, ip: s.ip, ua: s.ua }));
      sendJson(res, 200, { sessions }, requestId);
    } catch (e) {
      sendErr(res, e, requestId);
    }
    return true;
  }
  {
    const m = path.match(/^\/api\/v1\/sessions\/([\w-]+)$/);
    if (m && method === "DELETE") {
      try {
        const u = requireUser(ctx);
        const s = store.db.sessions.find((x) => x.id === m[1] && x.userId === u.id);
        if (!s) {
          sendError(res, "NOT_FOUND", "Session not found.", undefined, requestId);
          return true;
        }
        await store.tx(() => {
          s.revokedAt = Date.now();
        });
        audit(store, { actorId: u.id, actor: u.usernameLower, action: "session.revoke", target: s.id, result: "ok", ip });
        sendJson(res, 200, { ok: true }, requestId);
      } catch (e) {
        sendErr(res, e, requestId);
      }
      return true;
    }
  }

  return false;
}

export function tunnelListFor(store: Store, userId: string, base: string): unknown[] {
  const now = Date.now();
  const metas = store.db.tunnels.filter((t) => t.userId === userId).sort((a, b) => b.connectedAt - a.connectedAt).slice(0, 50);
  return metas.map((meta) => {
    const live = liveById(meta.id);
    return {
      id: meta.id,
      routePath: meta.routePath,
      publicUrl: base + meta.routePath,
      slot: meta.slot,
      label: meta.label,
      status: live ? "online" : meta.status === "connected" ? "stale" : "offline",
      anonymous: meta.anon,
      connectedAt: meta.connectedAt,
      lastSeenAt: live ? live.lastHeartbeat : meta.lastSeenAt,
      uptimeSeconds: live ? Math.floor((now - live.connectedAt) / 1000) : null,
      upBytes: live ? live.upBytes : meta.upBytes,
      downBytes: live ? live.downBytes : meta.downBytes,
      expiresAt: live ? live.expiresAt : null,
    };
  });
}
