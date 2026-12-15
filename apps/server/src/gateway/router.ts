/** Public gateway: host/path router -> quota checks -> live tunnel -> local app. */
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  parsePublicPath, resolveUserRoute, newRequestId, isBrowserNavigation,
  rewriteTunnelLocation, publicRoutePrefixFor, buildTunnelCtxCookie, type AppConfig,
} from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { sendError, clientIp } from "../http";
import { serveOffline } from "../web/static";
import { liveByRoute, type LiveTunnel } from "../tunnels/registry";
import { dispatchToTunnel } from "../tunnels/handler";
import { snapshotFor, quotaBlockReason, addUsage } from "../usage";
import { logger } from "../logger";
import { newId } from "../../../../packages/shared/src/index";
import { enforceRoutePolicy, captureInspectorEntry } from "./policy";
import { checkRouteRateLimit, buildCorsHeaders, handleCorsPreflight, applyRewritePrefix, stripRemovedHeaders, recordRouteStats } from "./routeControls";
import {
  checkCircuit, recordCircuitSuccess, recordCircuitFailure,
  canCacheRequest, getCachedResponse, setCachedResponse,
  isMethodAllowed, isUserAgentBlocked, isCountryAllowed, transformQueryString,
} from "./resilience";
import { emitWebhook } from "../api/webhooks";
import { pushNotification } from "../api/notifications";
export { handlePublicUpgrade } from "./wsUpgrade";

export const SYSTEM_PREFIXES = new Set([
  "api", "admin", "dashboard", "docs", "login", "logout", "assets",
  "health", "ready", "metrics", "tunnel", "tunnels", "favicon",
  "register", "device", "pending", "chat",
]);

const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
]);

const SENSITIVE = new Set(["authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"]);

export function redactHeaders(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    out[k] = SENSITIVE.has(k.toLowerCase()) ? "[redacted]" : v;
  }
  return out;
}

function cleanHeaders(raw: IncomingMessage["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue;
    if (typeof v === "string") out[k] = v.slice(0, 8192);
    else if (Array.isArray(v)) out[k] = v.join(", ").slice(0, 8192);
  }
  return out;
}

export interface GatewayDeps {
  store: Store;
  cfg: AppConfig;
}

interface Admission {
  tunnel: LiveTunnel;
  userId: string | null;
  anonSessionId: string | null;
  routeId: string;
  routePath: string;
  ownerName: string;
}

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export async function handlePublicRequest(req: IncomingMessage, res: ServerResponse, deps: GatewayDeps): Promise<void> {
  const { store, cfg } = deps;
  const requestId = newRequestId();
  const started = Date.now();
  res.setHeader("x-request-id", requestId);
  const method = (req.method || "GET").toUpperCase();
  const rawUrl = req.url || "/";
  const pathname = rawUrl.split("?")[0];

  if (!ALLOWED_METHODS.has(method)) {
    sendError(res, "BAD_REQUEST", `Method ${method} not supported.`, undefined, requestId);
    return;
  }
  if (store.db.settings.maintenanceMode) {
    sendError(res, "MAINTENANCE_MODE", "Server is in maintenance mode. Try again shortly.", undefined, requestId);
    return;
  }

  let parsed: ReturnType<typeof parsePublicPath>;
  try {
    parsed = parsePublicPath(decodeURI(pathname));
  } catch {
    sendError(res, "BAD_REQUEST", "Undecodable request path.", undefined, requestId);
    return;
  }
  if (!parsed) {
    sendError(res, "NOT_FOUND", "No tunnel route at this path.", undefined, requestId);
    return;
  }

  // Anonymous path-token routes look like /a-xxxx (never collide with usernames:
  // usernames min length 3, tokens contain hyphen+base64url; matched exactly).
  let adm: Admission | null = null;
  let matchedRoute: import("../db/store").RouteRow | null = null;
  let shareCookieHeader: string | undefined;
  let publicPrefix = `/${parsed.username}`;
  const isBrowserNav = isBrowserNavigation(req.headers.accept, req.headers["sec-fetch-mode"] as string | undefined);
  const pubIp = clientIp(req, cfg.trustProxy);
  if (parsed.username.startsWith("a-")) {
    // Anonymous routes: token namespace reserved at registration (usernames may not start with "a-").
    const found = admitAnon(store, parsed.username);
    if (found === "expired") {
      sendError(res, "ANON_EXPIRED", "Anonymous session expired.", undefined, requestId);
      return;
    }
    if (!found) {
      sendError(res, "NOT_FOUND", "Anonymous route not found.", undefined, requestId);
      return;
    }
    if (!found.tunnel) {
      serveOffline(res, cfg, `/${parsed.username}`, requestId);
      logReq(store, requestId, method, pathname, 502, Date.now() - started, 0, 0, "none", "anon");
      return;
    }
    publicPrefix = `/${parsed.username}`;
    if (isBrowserNav && (method === "GET" || method === "HEAD") && decodeURI(pathname) === publicPrefix) {
      const qs = rawUrl.includes("?") ? "?" + rawUrl.split("?").slice(1).join("?") : "";
      res.writeHead(307, {
        location: `${publicPrefix}/${qs}`,
        "set-cookie": buildTunnelCtxCookie(publicPrefix),
        "cache-control": "no-store",
        "x-request-id": requestId,
      });
      res.end();
      return;
    }
    adm = found as Admission;
  } else {
    const userRoutes = store.db.routes.filter((r) => r.usernameLower === parsed!.username);
    const resolved = resolveUserRoute(decodeURI(pathname), userRoutes);
    const route = resolved?.route;
    if (!route || !resolved) {
      sendError(res, "NOT_FOUND", "No tunnel route at this path.", undefined, requestId);
      return;
    }
    parsed = { username: parsed.username, slot: resolved.slot, rest: resolved.rest };
    publicPrefix = publicRoutePrefixFor(parsed.username, route.slot, route.slug, resolved.matchedBySlug);
    const owner = store.db.users.find((u) => u.id === route.userId);
    if (!owner) {
      sendError(res, "NOT_FOUND", "Route owner not found.", undefined, requestId);
      return;
    }
    if (owner.status !== "active") {
      sendError(res, "ACCOUNT_SUSPENDED", "Route owner account is suspended.", undefined, requestId);
      return;
    }
    const routePath = route.slot === 1 ? `/${parsed.username}` : `/${parsed.username}/${route.slot}`;
    const rlRetry = checkRouteRateLimit(route, pubIp);
    if (rlRetry > 0) {
      res.setHeader("retry-after", String(rlRetry));
      sendError(res, "RATE_LIMITED", "Route rate limit exceeded.", undefined, requestId);
      return;
    }
    if (route.paused) {
      sendError(res, "MAINTENANCE_MODE", route.offlineMessage || route.offlineTitle || "Route is paused for maintenance.", undefined, requestId);
      return;
    }
    if (!isMethodAllowed(route, method)) {
      res.setHeader("allow", (route.allowedMethods || []).join(", "));
      sendError(res, "METHOD_NOT_ALLOWED", `Method ${method} is not allowed on this route.`, undefined, requestId);
      return;
    }
    if (isUserAgentBlocked(route, req.headers["user-agent"])) {
      sendError(res, "FORBIDDEN", "User-Agent is blocked by this route's policy.", undefined, requestId);
      return;
    }
    if (!isCountryAllowed(route, req.headers["cf-ipcountry"], req.headers["x-vercel-ip-country"])) {
      sendError(res, "FORBIDDEN", "Region/country is not permitted by this route's policy.", undefined, requestId);
      return;
    }
    if (handleCorsPreflight(req, res, route, requestId)) return;
    const pol = enforceRoutePolicy(req, res, route, pubIp, requestId);
    if (!pol.allowed) {
      emitWebhook(store, owner.id, "route.policy_denied", { routePath, ip: pubIp, status: pol.status });
      return;
    }
    shareCookieHeader = pol.setShareCookie;
    matchedRoute = route;
    if (isBrowserNav && (method === "GET" || method === "HEAD") && decodeURI(pathname) === publicPrefix) {
      const qs = rawUrl.includes("?") ? "?" + rawUrl.split("?").slice(1).join("?") : "";
      const sc: string[] = [buildTunnelCtxCookie(publicPrefix)];
      if (shareCookieHeader) sc.push(shareCookieHeader);
      res.writeHead(307, {
        location: `${publicPrefix}/${qs}`,
        "set-cookie": sc,
        "cache-control": "no-store",
        "x-request-id": requestId,
      });
      res.end();
      return;
    }
    if (route.mockResponse?.enabled) {
      const mBody = Buffer.from(route.mockResponse.body || "", "utf8");
      const corsH = buildCorsHeaders(route, typeof req.headers.origin === "string" ? req.headers.origin : undefined);
      const mockHeaders: Record<string, string | string[]> = {
        "content-type": route.mockResponse.contentType || "application/json",
        "content-length": String(mBody.length),
        "x-request-id": requestId,
        "x-tmin-mock": "1",
        ...corsH,
        ...(route.customHeaders?.response || {}),
      };
      if (shareCookieHeader) mockHeaders["set-cookie"] = shareCookieHeader;
      stripRemovedHeaders(mockHeaders, route.removeHeaders);
      const ms = Date.now() - started;
      recordRouteStats(store, route, route.mockResponse.status, 0, mBody.length);
      logReq(store, requestId, method, pathname, route.mockResponse.status, ms, 0, mBody.length, "mock", route.id);
      captureInspectorEntry(store, cfg, route, {
        requestId, tunnelId: "mock", method, path: parsed.rest || "/", status: route.mockResponse.status,
        ms, clientIp: pubIp, reqHeaders: cleanHeaders(req.headers), resHeaders: mockHeaders,
        reqBody: Buffer.alloc(0), resChunks: [mBody], upBytes: 0, downBytes: mBody.length,
      });
      res.writeHead(route.mockResponse.status, mockHeaders);
      res.end(method === "HEAD" ? undefined : mBody);
      return;
    }
    const tunnel = liveByRoute(routePath) ?? undefined;
    if (!tunnel) {
      recordRouteStats(store, route, 502, 0, 0);
      serveOffline(res, cfg, routePath, requestId, route.offlineTitle);
      logReq(store, requestId, method, pathname, 502, Date.now() - started, 0, 0, "none", route.id);
      return;
    }
    const cb = checkCircuit(route);
    if (!cb.allowed) {
      res.setHeader("retry-after", String(cb.retryAfterSec));
      recordRouteStats(store, route, 503, 0, 0);
      sendError(res, "CIRCUIT_OPEN", "Route circuit breaker is open. Retry shortly.", undefined, requestId);
      logReq(store, requestId, method, pathname, 503, Date.now() - started, 0, 0, tunnel.id, route.id);
      return;
    }
    // Quota gate (fail closed, server authoritative).
    const snap = snapshotFor(store, owner, cfg);
    const blocked = quotaBlockReason(snap);
    if (blocked) {
      emitWebhook(store, owner.id, "quota.exceeded", { direction: blocked, routePath });
      pushNotification(store, owner.id, "quota.exceeded", "Daily quota exhausted", `Your ${blocked} bandwidth quota was exhausted on ${routePath}.`, { routeId: route.id, direction: blocked });
      sendError(res, blocked === "upload" ? "QUOTA_EXCEEDED_UPLOAD" : "QUOTA_EXCEEDED_DOWNLOAD", "Owner bandwidth quota exhausted for today.", undefined, requestId);
      return;
    }
    maybeNotifyQuotaWarn(store, owner.id, snap, cfg.usageWarnPercent, routePath);
    adm = { tunnel, userId: owner.id, anonSessionId: null, routeId: route.id, routePath, ownerName: owner.usernameLower };
  }

  // Read body bounded, with client-disconnect cancellation.
  const routeMaxBody = matchedRoute?.maxBodyBytes && matchedRoute.maxBodyBytes > 0 ? Math.min(matchedRoute.maxBodyBytes, cfg.maxBodyBytes) : cfg.maxBodyBytes;
  const maxBody = adm.anonSessionId ? Math.min(cfg.maxBodyBytes, cfg.anonymousMaxBodyBytes) : routeMaxBody;
  let body: Buffer;
  try {
    body = await readBounded(req, maxBody);
  } catch (e: unknown) {
    const code = (e as { code?: string }).code;
    if (code === "PAYLOAD_TOO_LARGE") {
      sendError(res, "PAYLOAD_TOO_LARGE", "Request body exceeds the maximum size.", undefined, requestId);
      return;
    }
    sendError(res, "BAD_REQUEST", "Failed to read request body.", undefined, requestId);
    return;
  }

  const rewrittenRest = applyRewritePrefix(parsed.rest || "/", matchedRoute?.rewritePrefix);
  const qs = transformQueryString(rawUrl, matchedRoute?.stripQuery, matchedRoute?.addQuery);
  const fwdPath = rewrittenRest + qs;

  if (canCacheRequest(matchedRoute, method, req)) {
    const cached = getCachedResponse(matchedRoute!.id, fwdPath);
    if (cached) {
      const hitHeaders: Record<string, string | string[]> = { ...cached.headers, "x-tmin-cache": "HIT", "x-request-id": requestId };
      if (shareCookieHeader) {
        const existing = hitHeaders["set-cookie"];
        hitHeaders["set-cookie"] = existing ? (Array.isArray(existing) ? [...existing, shareCookieHeader] : [existing, shareCookieHeader]) : shareCookieHeader;
      }
      const ms = Date.now() - started;
      recordRouteStats(store, matchedRoute!, cached.status, 0, method === "HEAD" ? 0 : cached.body.length);
      logReq(store, requestId, method, pathname, cached.status, ms, 0, method === "HEAD" ? 0 : cached.body.length, "cache", matchedRoute!.id);
      res.writeHead(cached.status, hitHeaders);
      res.end(method === "HEAD" ? undefined : cached.body);
      return;
    }
  }
  const headers = cleanHeaders(req.headers);
  if (matchedRoute?.customHeaders?.request) {
    for (const [k, v] of Object.entries(matchedRoute.customHeaders.request)) headers[k] = v;
  }
  if (matchedRoute?.removeHeaders) stripRemovedHeaders(headers, matchedRoute.removeHeaders);
  headers["x-request-id"] = requestId;
  headers["x-forwarded-for"] = pubIp;
  const inboundProto = req.headers["x-forwarded-proto"];
  headers["x-forwarded-proto"] = cfg.trustProxy && typeof inboundProto === "string" && inboundProto.length > 0
    ? inboundProto.split(",")[0].trim()
    : "http";

  const wsUpgrade = (req.headers.upgrade || "").toLowerCase() === "websocket";
  if (wsUpgrade) {
    // Plain-HTTP gateway cannot complete a WS handshake without tunnel accept;
    // route through upgrade path instead.
    sendError(res, "BAD_REQUEST", "WebSocket must connect with an Upgrade request.", undefined, requestId);
    return;
  }

  // Mid-stream anon expiry: dispatch re-checks at admission; sweeper kills stale.
  if (adm.tunnel.expiresAt !== null && adm.tunnel.expiresAt <= Date.now()) {
    sendError(res, "ANON_EXPIRED", "Anonymous session expired.", undefined, requestId);
    return;
  }

  try {
    const out = await dispatchToTunnel(
      adm.tunnel,
      { requestId, method, path: fwdPath, headers, wsUpgrade: false },
      body,
      { cfg },
      { userId: adm.userId, anonSessionId: adm.anonSessionId, routeId: adm.routeId },
      matchedRoute ? { timeoutMs: matchedRoute.timeoutMs, maxBodyBytes: matchedRoute.maxBodyBytes } : undefined,
    );
    const total = out.chunks.reduce((n, c) => n + c.length, 0);
    if (adm.userId) addUsage(store, adm.userId, body.length, total);
    adm.tunnel.downBytes += total;
    const safe: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(out.headers)) {
      if (HOP_BY_HOP.has(k.toLowerCase())) continue;
      safe[k] = v;
    }
    if (out.setCookies && out.setCookies.length > 0) {
      for (const k of Object.keys(safe)) {
        if (k.toLowerCase() === "set-cookie") delete safe[k];
      }
      safe["set-cookie"] = [...out.setCookies];
    }
    if (matchedRoute) {
      if (out.status === 502 || out.status === 504) recordCircuitFailure(store, matchedRoute, `HTTP ${out.status}`);
      else recordCircuitSuccess(matchedRoute);
      const corsH = buildCorsHeaders(matchedRoute, typeof req.headers.origin === "string" ? req.headers.origin : undefined);
      Object.assign(safe, corsH);
      if (matchedRoute.customHeaders?.response) {
        for (const [k, v] of Object.entries(matchedRoute.customHeaders.response)) safe[k] = v;
      }
      stripRemovedHeaders(safe, matchedRoute.removeHeaders);
      recordRouteStats(store, matchedRoute, out.status, body.length, total);
      if (canCacheRequest(matchedRoute, method, req)) {
        if (method === "GET") setCachedResponse(matchedRoute, fwdPath, out.status, safe, out.chunks);
        safe["x-tmin-cache"] = "MISS";
      }
    }
    if (isBrowserNav && out.status >= 300 && out.status < 400) {
      const locKey = Object.keys(safe).find((k) => k.toLowerCase() === "location");
      if (locKey && typeof safe[locKey] === "string") {
        safe[locKey] = rewriteTunnelLocation(safe[locKey] as string, publicPrefix);
      }
    }
    if (shareCookieHeader) {
      const existing = safe["set-cookie"];
      safe["set-cookie"] = existing ? (Array.isArray(existing) ? [...existing, shareCookieHeader] : [existing, shareCookieHeader]) : shareCookieHeader;
    }
    if (isBrowserNav) {
      const ctxCookie = buildTunnelCtxCookie(publicPrefix);
      const existing = safe["set-cookie"];
      safe["set-cookie"] = existing ? (Array.isArray(existing) ? [...existing, ctxCookie] : [existing, ctxCookie]) : ctxCookie;
    }
    const ms = Date.now() - started;
    logReq(store, requestId, method, pathname, out.status, ms, body.length, total, adm.tunnel.id, adm.routeId);
    if (matchedRoute) {
      captureInspectorEntry(store, cfg, matchedRoute, {
        requestId,
        tunnelId: adm.tunnel.id,
        method,
        path: fwdPath,
        status: out.status,
        ms,
        clientIp: pubIp,
        reqHeaders: headers,
        resHeaders: safe,
        reqBody: body,
        resChunks: out.chunks,
        upBytes: body.length,
        downBytes: total,
      });
    }
    if (method === "HEAD") {
      res.writeHead(out.status, { ...safe, "x-request-id": requestId });
      res.end();
      return;
    }
    res.writeHead(out.status, { ...safe, "x-request-id": requestId });
    for (const c of out.chunks) {
      if (!res.write(c)) {
        await new Promise<void>((r) => res.once("drain", r));
      }
    }
    res.end();
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code ?? "UPSTREAM_UNAVAILABLE") as
      | "UPSTREAM_UNAVAILABLE" | "GATEWAY_TIMEOUT" | "ANON_EXPIRED" | "RATE_LIMITED" | "PAYLOAD_TOO_LARGE";
    if (matchedRoute && (code === "UPSTREAM_UNAVAILABLE" || code === "GATEWAY_TIMEOUT")) {
      recordCircuitFailure(store, matchedRoute, code);
    }
    if (code === "GATEWAY_TIMEOUT") sendError(res, "GATEWAY_TIMEOUT", "Local application did not respond in time.", undefined, requestId);
    else if (code === "ANON_EXPIRED") sendError(res, "ANON_EXPIRED", "Anonymous session expired.", undefined, requestId);
    else if (code === "RATE_LIMITED") sendError(res, "RATE_LIMITED", "Tunnel is busy. Retry shortly.", undefined, requestId);
    else if (code === "PAYLOAD_TOO_LARGE") sendError(res, "PAYLOAD_TOO_LARGE", "Body too large.", undefined, requestId);
    else {
      serveOffline(res, cfg, adm.routePath, requestId, matchedRoute?.offlineTitle);
    }
    const errStatus = code === "GATEWAY_TIMEOUT" ? 504 : 502;
    if (matchedRoute) recordRouteStats(store, matchedRoute, errStatus, body.length, 0);
    logReq(store, requestId, method, pathname, errStatus, Date.now() - started, body.length, 0, adm.tunnel.id, adm.routeId);
  }
}

const quotaWarnedDay = new Map<string, string>();

function maybeNotifyQuotaWarn(
  store: Store,
  userId: string,
  snap: ReturnType<typeof snapshotFor>,
  warnPercent: number,
  routePath: string,
): void {
  if (warnPercent <= 0 || warnPercent >= 100) return;
  const day = snap.periodStart.slice(0, 10);
  if (quotaWarnedDay.get(userId) === day) return;
  const upPct = snap.uploadLimit > 0 ? (snap.uploadUsed / snap.uploadLimit) * 100 : 0;
  const downPct = snap.downloadLimit > 0 ? (snap.downloadUsed / snap.downloadLimit) * 100 : 0;
  const maxPct = Math.max(upPct, downPct);
  if (maxPct >= warnPercent) {
    quotaWarnedDay.set(userId, day);
    const pct = Math.round(maxPct);
    emitWebhook(store, userId, "quota.warning", { percent: pct, routePath });
    pushNotification(store, userId, "quota.warning", "Quota warning", `Daily bandwidth usage reached ${pct}% on ${routePath}.`, { percent: pct });
  }
}

interface AnonAdmission {
  tunnel: LiveTunnel | null;
  userId: null;
  anonSessionId: string;
  routeId: string;
  routePath: string;
  ownerName: string;
}

/** Returns the admission, "expired" when the session row exists but is no longer active, or null. */
function admitAnon(store: Store, token: string): AnonAdmission | "expired" | null {
  const sess = store.db.anonSessions.find((s) => s.pathToken === token);
  if (!sess) return null;
  if (sess.status !== "active" || sess.expiresAt <= Date.now()) return "expired";
  const routePath = `/${sess.pathToken}`;
  const tunnel = liveByRoute(routePath) ?? null;
  return { tunnel, userId: null, anonSessionId: sess.id, routeId: sess.id, routePath, ownerName: "anonymous" };
}

function readBounded(req: IncomingMessage, max: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let done = false;
    req.on("data", (c: Buffer) => {
      if (done) return;
      size += c.length;
      if (size > max) {
        done = true;
        reject(Object.assign(new Error("too large"), { code: "PAYLOAD_TOO_LARGE" }));
        req.resume();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on("close", () => {
      if (!done) {
        done = true;
        reject(Object.assign(new Error("client disconnect"), { code: "BAD_REQUEST" }));
      }
    });
    req.on("error", (e) => {
      if (!done) {
        done = true;
        reject(e);
      }
    });
  });
}

function logReq(
  store: Store,
  requestId: string,
  method: string,
  path: string,
  status: number,
  ms: number,
  upBytes: number,
  downBytes: number,
  tunnelId: string,
  routeId: string,
): void {
  store.db.requestLogs.push({
    id: newId("rlog"),
    at: Date.now(),
    requestId,
    method,
    path: path.slice(0, 512),
    status,
    ms,
    upBytes,
    downBytes,
    tunnelId,
    routeId,
  });
  if (store.db.requestLogs.length > 2000) {
    store.db.requestLogs.splice(0, store.db.requestLogs.length - 2000);
  }
  store.markDirty();
  logger.debug("gateway request", { requestId, method, status, ms });
}
