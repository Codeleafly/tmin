/**
 * Per-route gateway controls: CORS builder, rate limiting, path rewrite, header removal, live counters.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Store, RouteRow } from "../db/store";

const routeHits = new Map<string, { count: number; resetAt: number }>();

export function checkRouteRateLimit(route: RouteRow, ip: string, now = Date.now()): number {
  const limit = route.rateLimitPerMin || 0;
  if (limit <= 0) return 0;
  const key = `${route.id}:${ip}`;
  const cur = routeHits.get(key);
  if (!cur || cur.resetAt <= now) {
    routeHits.set(key, { count: 1, resetAt: now + 60_000 });
    return 0;
  }
  cur.count += 1;
  if (cur.count > limit) {
    return Math.max(1, Math.ceil((cur.resetAt - now) / 1000));
  }
  return 0;
}

export function buildCorsHeaders(route: RouteRow, origin: string | undefined): Record<string, string> {
  const cors = route.cors;
  if (!cors || !cors.enabled) return {};
  const origins = cors.origins || ["*"];
  const wildcard = origins.includes("*");
  let allowOrigin = "";
  if (wildcard && !cors.credentials) {
    allowOrigin = "*";
  } else if (origin && (wildcard || origins.some((o) => o.toLowerCase() === origin.toLowerCase()))) {
    allowOrigin = origin;
  }
  if (!allowOrigin) return {};
  const out: Record<string, string> = {
    "access-control-allow-origin": allowOrigin,
    "access-control-allow-methods": (cors.methods && cors.methods.length ? cors.methods : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]).join(", "),
    "access-control-allow-headers": "Content-Type, Authorization, X-Requested-With, X-Tmin-Share, X-Tmin-Access",
    "vary": "Origin",
  };
  if (cors.credentials && allowOrigin !== "*") {
    out["access-control-allow-credentials"] = "true";
  }
  return out;
}

export function handleCorsPreflight(
  req: IncomingMessage,
  res: ServerResponse,
  route: RouteRow,
  requestId: string,
): boolean {
  if (!route.cors?.enabled) return false;
  if ((req.method || "").toUpperCase() !== "OPTIONS") return false;
  if (!req.headers["access-control-request-method"]) return false;
  const corsH = buildCorsHeaders(route, typeof req.headers.origin === "string" ? req.headers.origin : undefined);
  const reqHdrs = typeof req.headers["access-control-request-headers"] === "string" ? req.headers["access-control-request-headers"] : "";
  if (reqHdrs && corsH["access-control-allow-origin"]) {
    corsH["access-control-allow-headers"] = reqHdrs.slice(0, 512);
  }
  res.writeHead(204, { ...corsH, "x-request-id": requestId, "access-control-max-age": "600" });
  res.end();
  return true;
}

export function applyRewritePrefix(rest: string, rewritePrefix: string | undefined): string {
  if (!rewritePrefix) return rest || "/";
  const p = rewritePrefix.replace(/\/+$/, "");
  if (!p) return rest || "/";
  if (!rest || rest === "/") return p;
  return p + (rest.startsWith("/") ? rest : "/" + rest);
}

export function stripRemovedHeaders(headers: Record<string, string | string[]>, removeHeaders: string[] | undefined): void {
  if (!removeHeaders || removeHeaders.length === 0) return;
  const set = new Set(removeHeaders.map((h) => h.toLowerCase()));
  set.delete("x-request-id");
  for (const k of Object.keys(headers)) {
    if (set.has(k.toLowerCase())) delete headers[k];
  }
}

export function recordRouteStats(store: Store, route: RouteRow, status: number, upBytes: number, downBytes: number): void {
  if (!route.stats) route.stats = { requestsCount: 0, errorCount: 0, upBytes: 0, downBytes: 0 };
  route.stats.requestsCount += 1;
  if (status >= 500) route.stats.errorCount += 1;
  route.stats.upBytes += upBytes;
  route.stats.downBytes += downBytes;
  store.markDirty();
}
