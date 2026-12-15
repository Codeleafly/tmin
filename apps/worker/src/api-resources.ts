/** Worker REST API handlers for resources, policies, inspector, webhooks, and admin. */
import { routePathFor, publicUrlFor } from "../../../packages/shared/src/routes";
import { formatBytes } from "../../../packages/shared/src/quota";
import { validateUsername } from "../../../packages/shared/src/usernames";
import { str } from "../../../packages/shared/src/validate";
import { buildOpenApi } from "../../server/src/api/openapi";
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore, RouteRow, WebhookRow } from "./db";
import { newBearerToken, sha256Hex, hashPassword, newId, newRequestId, randomBytes } from "./crypto";
import { jsonRes, errRes, readJsonBody, clientIp, resolveAuth, requireUser, requireActiveUser, requireAdmin, publicUser, audit, snapshotFor, addUsage } from "./helpers";
import { sanitizeHeaderMap, captureInspectorEntry, validateWebhookUrl, deliverWebhook, WEBHOOK_EVENTS } from "./policy";
import type { TunnelHubRuntime } from "./tunnel";

function safeRoute(r: RouteRow, ownerName: string, base: string, online: boolean) {
  return {
    id: r.id,
    slot: r.slot,
    path: routePathFor(ownerName, r.slot),
    publicUrl: publicUrlFor(base, ownerName, r.slot),
    online,
    createdAt: r.createdAt,
    inspectorEnabled: !!r.inspectorEnabled,
    customHeaders: r.customHeaders || { request: {}, response: {} },
    policy: r.policy
      ? {
          mode: r.policy.mode,
          basicUser: r.policy.basicUser || null,
          hasSecret: !!r.policy.secretHash,
          allowlist: r.policy.allowlist || [],
          shareTokens: (r.policy.shareTokens || []).map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, createdAt: t.createdAt, expiresAt: t.expiresAt })),
          updatedAt: r.policy.updatedAt,
        }
      : { mode: "public", basicUser: null, hasSecret: false, allowlist: [], shareTokens: [], updatedAt: r.createdAt },
  };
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

function pageOf<T>(items: T[], q: URLSearchParams) {
  const page = Math.max(1, Number(q.get("page") || 1));
  const limit = Math.min(100, Math.max(1, Number(q.get("limit") || 20)));
  return { data: items.slice((page - 1) * limit, (page - 1) * limit + limit), page, limit, total: items.length };
}

export async function handleWorkerApi(
  req: Request,
  store: WorkerStore,
  cfg: WorkerConfig,
  rt: TunnelHubRuntime,
  url: URL,
  requestId: string,
): Promise<Response> {
  const path = url.pathname;
  const method = req.method.toUpperCase();
  const ip = clientIp(req);
  const ctx = await resolveAuth(store, req);
  if (ctx.via === "token") store.flush();

  if (method === "GET" && path === "/api/v1/openapi.json") {
    return jsonRes(200, buildOpenApi(cfg.publicBaseUrl), requestId);
  }

  // ---- /api/v1/me* ----
  if (method === "GET" && path === "/api/v1/me") {
    const u = requireUser(ctx);
    return jsonRes(200, { user: publicUser(u, cfg) }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/usage") {
    const u = requireActiveUser(ctx);
    return jsonRes(200, { usage: snapshotFor(store, u, cfg), warnPercent: cfg.usageWarnPercent }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/limits") {
    const u = requireActiveUser(ctx);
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
    return jsonRes(200, { tunnels: rt.tunnelListFor(u.id) }, requestId);
  }
  if (method === "GET" && path === "/api/v1/me/routes") {
    const u = requireActiveUser(ctx);
    const live = rt.liveForUser(u.id);
    const routes = store.db.routes.filter((r) => r.userId === u.id).sort((a, b) => a.slot - b.slot)
      .map((r) => safeRoute(r, u.usernameLower, cfg.publicBaseUrl, live.some((t) => t.slot === r.slot)));
    return jsonRes(200, { routes, availableSlots: [1, 2, 3].filter((s) => !routes.some((r) => r.slot === s)) }, requestId);
  }

  // ---- tokens ----
  if (path === "/api/v1/tokens" && (method === "GET" || method === "POST")) {
    const u = requireActiveUser(ctx);
    if (method === "GET") {
      const tokens = store.db.tokens.filter((t) => t.userId === u.id && t.revokedAt === null)
        .map((t) => ({ id: t.id, name: t.name, prefix: t.prefix, scopes: t.scopes, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt }));
      return jsonRes(200, { tokens }, requestId);
    }
    const body = await readJsonBody(req, 4096);
    const name = typeof body.name === "string" ? body.name.slice(0, 64) || "cli" : "cli";
    const days = typeof body.expiresInDays === "number" ? body.expiresInDays : null;
    if (days !== null && (days < 1 || days > 365)) return errRes("BAD_REQUEST", "expiresInDays must be 1..365.", requestId);
    const { secret, prefix, hash } = await newBearerToken();
    const now = Date.now();
    const row = { id: newId("tok"), userId: u.id, name, prefix, tokenHash: hash, scopes: ["tunnel", "api"], createdAt: now, expiresAt: days ? now + days * 86400_000 : null, lastUsedAt: null, revokedAt: null };
    store.db.tokens.push(row);
    audit(store, { actorId: u.id, actor: u.usernameLower, action: "token.create", target: row.id, result: "ok", ip });
    store.flush();
    return jsonRes(201, { token: { id: row.id, name: row.name, prefix: row.prefix, expiresAt: row.expiresAt }, secret, warning: "Store this secret now. It cannot be retrieved again." }, requestId);
  }
  {
    const m = path.match(/^\/api\/v1\/tokens\/([\w-]+)$/);
    if (m && method === "DELETE") {
      const u = requireActiveUser(ctx);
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
    return jsonRes(200, { tunnels: rt.tunnelListFor(u.id) }, requestId);
  }
  if (method === "POST" && path === "/api/v1/tunnels") {
    const u = requireActiveUser(ctx);
    const body = await readJsonBody(req, 4096);
    const slot = typeof body.slot === "number" ? body.slot : 1;
    if (![1, 2, 3].includes(slot)) return errRes("BAD_REQUEST", "slot must be 1, 2 or 3.", requestId);
    const route = allocateRoute(store, u.id, u.usernameLower, slot);
    audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.ensure", target: route.id, result: "ok", ip });
    store.flush();
    return jsonRes(201, { route: { id: route.id, slot, path: routePathFor(u.usernameLower, slot), publicUrl: publicUrlFor(cfg.publicBaseUrl, u.usernameLower, slot) }, hint: "Now run: tmin http <port> --slot " + slot }, requestId);
  }
  {
    const m = path.match(/^\/api\/v1\/tunnels\/([\w-]+)(\/metrics)?$/);
    if (m) {
      const u = requireActiveUser(ctx);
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
    const live = rt.liveForUser(u.id);
    const routes = store.db.routes.filter((r) => r.userId === u.id).sort((a, b) => a.slot - b.slot)
      .map((r) => safeRoute(r, u.usernameLower, cfg.publicBaseUrl, live.some((t) => t.slot === r.slot)));
    return jsonRes(200, { routes }, requestId);
  }
  if (method === "POST" && path === "/api/v1/routes") {
    const u = requireActiveUser(ctx);
    const body = await readJsonBody(req, 4096);
    const slot = typeof body.slot === "number" ? body.slot : 1;
    if (![1, 2, 3].includes(slot)) return errRes("BAD_REQUEST", "slot must be 1, 2 or 3.", requestId);
    const route = allocateRoute(store, u.id, u.usernameLower, slot);
    store.flush();
    return jsonRes(201, { route: safeRoute(route, u.usernameLower, cfg.publicBaseUrl, false) }, requestId);
  }
  {
    const mShDel = path.match(/^\/api\/v1\/routes\/([\w-]+)\/share-tokens\/([\w-]+)$/);
    if (mShDel && method === "DELETE") {
      const u = requireActiveUser(ctx);
      const route = store.db.routes.find((r) => r.id === mShDel[1] && (u.role === "admin" || r.userId === u.id));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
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
      const route = store.db.routes.find((r) => r.id === mSh[1] && (u.role === "admin" || r.userId === u.id));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      const body = await readJsonBody(req, 4096);
      const name = typeof body.name === "string" ? body.name.trim().slice(0, 64) || "share" : "share";
      const days = typeof body.expiresInDays === "number" ? body.expiresInDays : null;
      if (days !== null && (days < 1 || days > 365)) return errRes("BAD_REQUEST", "expiresInDays must be 1..365.", requestId);
      const { secret, prefix, hash } = await newBearerToken();
      const now = Date.now();
      const entry = { id: newId("shr"), name, prefix, hash, createdAt: now, expiresAt: days ? now + days * 86400_000 : null };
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
      const route = store.db.routes.find((r) => r.id === mPol[1] && (u.role === "admin" || r.userId === u.id));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      const body = await readJsonBody(req, 8192);
      const mode = body.mode;
      if (mode !== undefined && !["public", "basic", "bearer", "ip_allowlist", "share_token"].includes(String(mode))) {
        return errRes("BAD_REQUEST", "Invalid policy mode.", requestId);
      }
      const now = Date.now();
      if (!route.policy) route.policy = { mode: "public", updatedAt: now };
      if (mode) route.policy.mode = mode as NonNullable<RouteRow["policy"]>["mode"];
      if (typeof body.basicUser === "string") route.policy.basicUser = body.basicUser.trim().slice(0, 64);
      if (typeof body.secret === "string" && body.secret.trim()) route.policy.secretHash = await sha256Hex(body.secret.trim());
      if (Array.isArray(body.allowlist)) {
        route.policy.allowlist = body.allowlist.filter((x): x is string => typeof x === "string").map((x) => x.trim()).filter(Boolean).slice(0, 64);
      }
      if (typeof body.inspectorEnabled === "boolean") route.inspectorEnabled = body.inspectorEnabled;
      if (body.customHeaders && typeof body.customHeaders === "object" && !Array.isArray(body.customHeaders)) {
        const ch = body.customHeaders as Record<string, unknown>;
        route.customHeaders = { request: sanitizeHeaderMap(ch.request), response: sanitizeHeaderMap(ch.response) };
      }
      route.policy.updatedAt = now;
      const owner = store.db.users.find((x) => x.id === route.userId);
      const ownerName = owner ? owner.usernameLower : route.usernameLower;
      audit(store, { actorId: u.id, actor: u.usernameLower, action: "route.policy", target: `${route.id}:${route.policy.mode}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { route: safeRoute(route, ownerName, cfg.publicBaseUrl, rt.liveForUser(route.userId).some((t) => t.slot === route.slot)) }, requestId);
    }
    const m = path.match(/^\/api\/v1\/routes\/([\w-]+)$/);
    if (m) {
      const u = requireActiveUser(ctx);
      const route = store.db.routes.find((r) => r.id === m[1] && (u.role === "admin" || r.userId === u.id));
      if (!route) return errRes("NOT_FOUND", "Route not found.", requestId);
      const owner = store.db.users.find((x) => x.id === route.userId);
      const ownerName = owner ? owner.usernameLower : "?";
      if (method === "GET") return jsonRes(200, { route: { ...safeRoute(route, ownerName, cfg.publicBaseUrl, rt.liveForUser(route.userId).some((t) => t.slot === route.slot)), owner: ownerName } }, requestId);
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
    if (path === "/api/v1/inspector/requests" && method === "GET") {
      const routeId = url.searchParams.get("routeId") || "";
      const tunnelId = url.searchParams.get("tunnelId") || "";
      const mFilter = (url.searchParams.get("method") || "").toUpperCase();
      const statusFilter = Number(url.searchParams.get("status") || "0");
      const search = (url.searchParams.get("search") || "").toLowerCase();
      const limit = Math.min(100, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      let items = store.db.inspector.filter((x) => u.role === "admin" || x.userId === u.id);
      if (routeId) items = items.filter((x) => x.routeId === routeId);
      if (tunnelId) items = items.filter((x) => x.tunnelId === tunnelId);
      if (mFilter) items = items.filter((x) => x.method === mFilter);
      if (statusFilter >= 100) items = items.filter((x) => x.status === statusFilter);
      if (search) items = items.filter((x) => x.path.toLowerCase().includes(search) || x.requestId.toLowerCase().includes(search));
      return jsonRes(200, { requests: [...items].sort((a, b) => b.at - a.at).slice(0, limit) }, requestId);
    }
    if (path === "/api/v1/inspector/requests" && method === "DELETE") {
      store.db.inspector = store.db.inspector.filter((x) => x.userId !== u.id);
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
    const m = path.match(/^\/api\/v1\/inspector\/requests\/([\w-]+)(\/replay)?$/);
    if (m) {
      const row = store.db.inspector.find((x) => x.id === m[1] && (u.role === "admin" || x.userId === u.id));
      if (!row) return errRes("NOT_FOUND", "Captured request not found.", requestId);
      if (method === "GET" && !m[2]) return jsonRes(200, { request: row }, requestId);
      if (method === "POST" && m[2] === "/replay") {
        const route = store.db.routes.find((r) => r.id === row.routeId);
        if (!route) return errRes("NOT_FOUND", "Route no longer exists.", requestId);
        const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
        const tunnel = rt.liveByRoute(routePath);
        if (!tunnel) return errRes("ROUTE_OFFLINE", "No live tunnel connected on this route to replay.", requestId);
        const replayRid = newRequestId();
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(row.reqHeaders)) if (v !== "[redacted]") headers[k] = v;
        headers["x-request-id"] = replayRid;
        headers["x-tmin-replay"] = row.requestId;
        const body = row.reqPreview && !row.reqPreview.startsWith("[binary ") ? new TextEncoder().encode(row.reqPreview) : new Uint8Array(0);
        const started = Date.now();
        const out = await rt.dispatchToTunnel(tunnel, { requestId: replayRid, method: row.method, path: row.path, headers, wsUpgrade: false }, body);
        addUsage(store, route.userId, body.byteLength, out.body.byteLength);
        captureInspectorEntry(store, cfg, route, {
          requestId: replayRid, tunnelId: tunnel.id, method: row.method, path: row.path, status: out.status,
          ms: Date.now() - started, clientIp: "replay", reqHeaders: headers, resHeaders: out.headers,
          reqBody: body, resBody: out.body, upBytes: body.byteLength, downBytes: out.body.byteLength,
        });
        store.flush();
        return jsonRes(200, {
          replayed: { requestId: replayRid, status: out.status, ms: Date.now() - started, downBytes: out.body.byteLength, preview: new TextDecoder().decode(out.body.subarray(0, cfg.inspectorMaxBodyBytes)) },
        }, requestId);
      }
    }
  }

  // ---- webhooks ----
  if (path.startsWith("/api/v1/webhooks")) {
    const u = requireActiveUser(ctx);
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
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
      if (method === "POST" && m[2] === "/test") {
        const status = await deliverWebhook(store, hook, "webhook.test", { user: u.usernameLower });
        return jsonRes(200, { ok: status >= 200 && status < 300, status }, requestId);
      }
    }
  }

  // ---- admin ----
  if (path.startsWith("/api/v1/admin")) {
    const admin = requireAdmin(ctx);
    if (method === "GET" && path === "/api/v1/admin/users") {
      const q = (url.searchParams.get("search") || "").toLowerCase();
      const status = url.searchParams.get("status") || "";
      let users = [...store.db.users];
      if (q) users = users.filter((u) => u.usernameLower.includes(q) || u.email.includes(q));
      if (status) users = users.filter((u) => u.status === status);
      users.sort((a, b) => (a.status === "pending" ? -1 : 1) - (b.status === "pending" ? -1 : 1) || b.createdAt - a.createdAt);
      const pg = pageOf(users, url.searchParams);
      return jsonRes(200, { ...pg, data: pg.data.map((u) => publicUser(u, cfg)) }, requestId);
    }
    const um = path.match(/^\/api\/v1\/admin\/users\/([\w-]+)(\/[\w-]+)?$/);
    if (um) {
      const target = store.db.users.find((u) => u.id === um[1]);
      if (!target) return errRes("NOT_FOUND", "User not found.", requestId);
      const sub = um[2] || "";
      if (method === "GET" && !sub) {
        const snap = snapshotFor(store, target, cfg);
        return jsonRes(200, { user: publicUser(target, cfg), usage: { up: snap.uploadUsed, down: snap.downloadUsed }, routes: store.db.routes.filter((r) => r.userId === target.id), tunnels: store.db.tunnels.filter((t) => t.userId === target.id).slice(-20) }, requestId);
      }
      const body = method === "PATCH" || method === "POST" ? await readJsonBody(req, 4096) : {};
      if (method === "PATCH" && sub === "/status") {
        const st = body.status;
        if (st !== "active" && st !== "suspended" && st !== "pending") return errRes("BAD_REQUEST", "status must be active, pending, or suspended.", requestId);
        target.status = st;
        target.updatedAt = Date.now();
        if (st !== "active") {
          for (const t of rt.liveForUser(target.id)) rt.terminateTunnel(t.id, st === "pending" ? "Account pending approval." : "Account suspended.");
        }
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.status", target: `${target.id}:${st}`, result: "ok", ip });
        store.flush();
        return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
      }
      if (method === "PATCH" && sub === "/limits") {
        const n = (v: unknown) => (typeof v === "number" && v >= -1 && v <= 1e15 ? Math.floor(v) : undefined);
        const up = n(body.uploadLimit), down = n(body.downloadLimit), mt = n(body.maxTunnels);
        if (up === undefined && down === undefined && mt === undefined) return errRes("BAD_REQUEST", "Provide uploadLimit, downloadLimit or maxTunnels.", requestId);
        if (up !== undefined) target.uploadLimit = up;
        if (down !== undefined) target.downloadLimit = down;
        if (mt !== undefined) target.maxTunnels = mt;
        target.updatedAt = Date.now();
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.limits", target: target.id, result: "ok", ip });
        store.flush();
        return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
      }
      if (method === "PATCH" && sub === "/role") {
        const role = body.role;
        if (role !== "admin" && role !== "user") return errRes("BAD_REQUEST", "role must be admin or user.", requestId);
        if (target.id === admin.id && role !== "admin") return errRes("FORBIDDEN", "You cannot demote your own account.", requestId);
        if (target.role === "admin" && role === "user" && store.db.users.filter((u) => u.role === "admin" && u.status === "active").length <= 1) {
          return errRes("FORBIDDEN", "Cannot demote the last active administrator.", requestId);
        }
        target.role = role;
        target.updatedAt = Date.now();
        if (role === "admin") { target.uploadLimit = -1; target.downloadLimit = -1; target.maxTunnels = -1; }
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.role", target: `${target.id}:${role}`, result: "ok", ip });
        store.flush();
        return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
      }
      if (method === "PATCH" && sub === "/username") {
        const v = validateUsername(typeof body.username === "string" ? body.username : "");
        if (!v.ok) return errRes(v.code, v.message, requestId);
        if (store.db.users.some((u) => u.usernameLower === v.value && u.id !== target.id)) return errRes("USERNAME_TAKEN", "Username is already taken.", requestId);
        if (rt.liveForUser(target.id).length > 0) return errRes("ROUTE_CONFLICT", "User has live tunnels. Terminate them before renaming.", requestId);
        const old = target.usernameLower;
        target.username = v.value; target.usernameLower = v.value; target.updatedAt = Date.now();
        for (const r of store.db.routes) if (r.userId === target.id) r.usernameLower = v.value;
        for (const m of store.db.tunnels) if (m.userId === target.id && !m.anon) m.routePath = m.slot === 1 ? `/${v.value}` : `/${v.value}/${m.slot}`;
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.rename", target: `${old}->${v.value}`, result: "ok", ip });
        store.flush();
        return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
      }
      if (method === "POST" && sub === "/revoke-sessions") {
        const now = Date.now();
        for (const s of store.db.sessions) if (s.userId === target.id && s.revokedAt === null) s.revokedAt = now;
        if (body.tokens !== false) for (const t of store.db.tokens) if (t.userId === target.id && t.revokedAt === null) t.revokedAt = now;
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.revoke", target: target.id, result: "ok", ip });
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
      if (method === "POST" && sub === "/reset-password") {
        const hashed = await hashPassword(typeof body.newPassword === "string" ? body.newPassword : "");
        target.passwordHash = hashed; target.updatedAt = Date.now();
        for (const s of store.db.sessions) if (s.userId === target.id && s.revokedAt === null) s.revokedAt = Date.now();
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.reset-password", target: target.id, result: "ok", ip });
        store.flush();
        return jsonRes(200, { ok: true }, requestId);
      }
    }
    if (method === "GET" && path === "/api/v1/admin/tunnels") return jsonRes(200, { live: rt.allLiveAdmin(), liveCount: rt.liveCount() }, requestId);
    const atm = path.match(/^\/api\/v1\/admin\/tunnels\/([\w-]+)$/);
    if (atm && method === "DELETE") {
      if (!rt.terminateTunnel(atm[1], "Terminated by administrator.")) return errRes("TUNNEL_NOT_FOUND", "Tunnel not found.", requestId);
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.tunnel.terminate", target: atm[1], result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
    if (method === "GET" && path === "/api/v1/admin/anon") return jsonRes(200, { sessions: rt.anonListAdmin() }, requestId);
    if (method === "GET" && path === "/api/v1/admin/metrics") return jsonRes(200, { metrics: rt.metricsAdmin() }, requestId);
    if (method === "GET" && path === "/api/v1/admin/audit-logs") {
      const q = (url.searchParams.get("search") || "").toLowerCase();
      let rows = [...store.db.audit].sort((a, b) => b.at - a.at);
      if (q) rows = rows.filter((a) => `${a.action} ${a.actor} ${a.target} ${a.result}`.toLowerCase().includes(q));
      return jsonRes(200, pageOf(rows, url.searchParams), requestId);
    }
    if (path === "/api/v1/admin/config/quotas") {
      if (method === "GET") {
        return jsonRes(200, { quotas: { freeMaxConcurrentTunnels: cfg.freeMaxConcurrentTunnels, freeUploadLimitBytes: cfg.freeUploadLimitBytes, freeDownloadLimitBytes: cfg.freeDownloadLimitBytes, anonymousTtlSeconds: cfg.anonymousTtlSeconds, usageWarnPercent: cfg.usageWarnPercent } }, requestId);
      }
      if (method === "PATCH") {
        const body = await readJsonBody(req, 4096);
        const apply = (k: "freeMaxConcurrentTunnels" | "freeUploadLimitBytes" | "freeDownloadLimitBytes" | "anonymousTtlSeconds" | "usageWarnPercent", min: number, max: number) => {
          const v = body[k];
          if (v === undefined) return;
          if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw Object.assign(new Error(`${k} must be an integer ${min}..${max}.`), { code: "BAD_REQUEST" });
          cfg[k] = v;
        };
        apply("freeMaxConcurrentTunnels", 1, 10);
        apply("freeUploadLimitBytes", 0, 1e15);
        apply("freeDownloadLimitBytes", 0, 1e15);
        apply("anonymousTtlSeconds", 60, 7200);
        apply("usageWarnPercent", 1, 99);
        store.db.settings.quotas = {
          freeMaxConcurrentTunnels: cfg.freeMaxConcurrentTunnels, freeUploadLimitBytes: cfg.freeUploadLimitBytes,
          freeDownloadLimitBytes: cfg.freeDownloadLimitBytes, anonymousTtlSeconds: cfg.anonymousTtlSeconds, usageWarnPercent: cfg.usageWarnPercent,
        };
        audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.config.quotas", target: "global", result: "ok", ip });
        store.flush();
        return jsonRes(200, { quotas: store.db.settings.quotas }, requestId);
      }
    }
    if (method === "POST" && path === "/api/v1/admin/maintenance") {
      const body = await readJsonBody(req, 4096);
      store.db.settings.maintenanceMode = !!body.enabled;
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.maintenance", target: store.db.settings.maintenanceMode ? "on" : "off", result: "ok", ip });
      store.flush();
      return jsonRes(200, { maintenanceMode: store.db.settings.maintenanceMode }, requestId);
    }
    if (method === "GET" && path === "/api/v1/admin/health") {
      return jsonRes(200, {
        health: {
          ok: true, uptimeSeconds: 0, liveTunnels: rt.liveCount(),
          db: { users: store.db.users.length, pendingUsers: store.db.users.filter((u) => u.status === "pending").length, routes: store.db.routes.length, usageRows: store.db.usage.length },
          maintenanceMode: store.db.settings.maintenanceMode,
        },
      }, requestId);
    }
  }

  return errRes("NOT_FOUND", "Unknown API endpoint.", requestId);
}
