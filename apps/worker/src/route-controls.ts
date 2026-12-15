/**
 * Worker route serialization, advanced route controls, CORS, rate limit, rewrite, and stats.
 * Zero node:* imports.
 */
import { routePathFor, publicUrlFor, isValidSlug, normalizeSlug, generateRandomSlug, slugUrlFor } from "../../../packages/shared/src/routes";
import type { WorkerStore, RouteRow } from "./db";
import { sha256Hex } from "./crypto";
import { sanitizeHeaderMap } from "./policy";
import { getCircuitState } from "./resilience";

const ALLOWED_CORS_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const ALLOWED_ROUTE_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export function safeRoute(r: RouteRow, ownerName: string, base: string, online: boolean) {
  return {
    id: r.id,
    slot: r.slot,
    slug: r.slug || null,
    path: routePathFor(ownerName, r.slot),
    publicUrl: publicUrlFor(base, ownerName, r.slot),
    aliasUrl: r.slug ? slugUrlFor(base, ownerName, r.slug) : null,
    online,
    createdAt: r.createdAt,
    inspectorEnabled: !!r.inspectorEnabled,
    paused: !!r.paused,
    offlineMessage: r.offlineMessage || "",
    offlineTitle: r.offlineTitle || "",
    rateLimitPerMin: r.rateLimitPerMin || 0,
    maxBodyBytes: r.maxBodyBytes || 0,
    timeoutMs: r.timeoutMs || 0,
    allowedMethods: r.allowedMethods || [],
    blockedUserAgents: r.blockedUserAgents || [],
    allowedCountries: r.allowedCountries || [],
    addQuery: r.addQuery || {},
    stripQuery: r.stripQuery || [],
    redactHeaders: r.redactHeaders || [],
    circuitBreaker: r.circuitBreaker || { enabled: false, failureThreshold: 5, cooldownSec: 30 },
    circuitState: getCircuitState(r.id),
    cacheTtlSeconds: r.cacheTtlSeconds || 0,
    healthCheck: r.healthCheck || { enabled: false, path: "/", expectedStatus: 200, intervalSec: 60 },
    healthState: r.healthState || { status: "unknown", lastStatus: null, latencyMs: null, checkedAt: null },
    collaborators: r.collaborators || [],
    denylist: r.denylist || [],
    cors: r.cors || { enabled: false, origins: ["*"], methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], credentials: false },
    mockResponse: r.mockResponse || { enabled: false, status: 200, contentType: "application/json", body: "{}" },
    rewritePrefix: r.rewritePrefix || "",
    removeHeaders: r.removeHeaders || [],
    stats: r.stats || { requestsCount: 0, errorCount: 0, upBytes: 0, downBytes: 0 },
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

export function validateRouteSlug(store: WorkerStore, userId: string, routeId: string, rawSlug: unknown): string | null {
  if (rawSlug === null || rawSlug === "") return null;
  if (typeof rawSlug !== "string") throw Object.assign(new Error("slug must be a string or null."), { code: "BAD_REQUEST" });
  const slug = normalizeSlug(rawSlug);
  if (!slug) return null;
  if (!isValidSlug(slug)) {
    throw Object.assign(new Error("Slug must be 2..32 chars, start with a letter, and use lowercase letters, digits, '-' or '_'."), { code: "BAD_REQUEST" });
  }
  const conflict = store.db.routes.find((r) => r.userId === userId && r.id !== routeId && r.slug === slug);
  if (conflict) throw Object.assign(new Error(`Slug "${slug}" is already assigned to slot ${conflict.slot}.`), { code: "ROUTE_CONFLICT" });
  return slug;
}

export function allocateRandomSlug(store: WorkerStore, userId: string, routeId: string): string {
  for (let i = 0; i < 10; i++) {
    const candidate = generateRandomSlug();
    if (!store.db.routes.some((r) => r.userId === userId && r.id !== routeId && r.slug === candidate)) {
      return candidate;
    }
  }
  return `${generateRandomSlug()}${Date.now().toString(36).slice(-3)}`;
}

export async function applyRouteSettings(store: WorkerStore, route: RouteRow, body: Record<string, unknown>): Promise<void> {
  const now = Date.now();
  const mode = body.mode;
  if (mode !== undefined && !["public", "basic", "bearer", "ip_allowlist", "share_token"].includes(String(mode))) {
    throw Object.assign(new Error("Invalid policy mode."), { code: "BAD_REQUEST" });
  }
  if (body.randomSlug === true) route.slug = allocateRandomSlug(store, route.userId, route.id);
  else if (body.slug !== undefined) route.slug = validateRouteSlug(store, route.userId, route.id, body.slug);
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
  if (typeof body.paused === "boolean") route.paused = body.paused;
  if (typeof body.offlineMessage === "string") route.offlineMessage = body.offlineMessage.trim().slice(0, 500);
  if (body.rateLimitPerMin !== undefined) {
    const n = Number(body.rateLimitPerMin);
    if (!Number.isInteger(n) || n < 0 || n > 100_000) throw Object.assign(new Error("rateLimitPerMin must be an integer 0..100000."), { code: "BAD_REQUEST" });
    route.rateLimitPerMin = n;
  }
  if (Array.isArray(body.denylist)) {
    route.denylist = body.denylist.filter((x): x is string => typeof x === "string").map((x) => x.trim()).filter(Boolean).slice(0, 64);
  }
  if (body.cors && typeof body.cors === "object" && !Array.isArray(body.cors)) {
    const c = body.cors as Record<string, unknown>;
    const origins = Array.isArray(c.origins) ? c.origins.filter((x): x is string => typeof x === "string").map((x) => x.trim()).filter(Boolean).slice(0, 32) : ["*"];
    const methods = Array.isArray(c.methods) ? c.methods.filter((x): x is string => typeof x === "string").map((x) => x.trim().toUpperCase()).filter((m) => ALLOWED_CORS_METHODS.has(m)) : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    route.cors = { enabled: !!c.enabled, origins: origins.length ? origins : ["*"], methods: methods.length ? methods : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], credentials: !!c.credentials };
  }
  if (body.mockResponse && typeof body.mockResponse === "object" && !Array.isArray(body.mockResponse)) {
    const mr = body.mockResponse as Record<string, unknown>;
    const st = mr.status !== undefined ? Number(mr.status) : 200;
    if (!Number.isInteger(st) || st < 200 || st > 599) throw Object.assign(new Error("mockResponse.status must be 200..599."), { code: "BAD_REQUEST" });
    const ct = typeof mr.contentType === "string" && mr.contentType.trim() ? mr.contentType.trim().slice(0, 128) : "application/json";
    const mBody = typeof mr.body === "string" ? mr.body.slice(0, 65536) : "";
    route.mockResponse = { enabled: !!mr.enabled, status: st, contentType: ct, body: mBody };
  }
  if (typeof body.rewritePrefix === "string") {
    const p = body.rewritePrefix.trim();
    if (p && (!p.startsWith("/") || p.includes("..") || p.length > 128)) throw Object.assign(new Error("rewritePrefix must start with '/' and not contain '..'."), { code: "BAD_REQUEST" });
    route.rewritePrefix = p.replace(/\/+$/, "");
  }
  if (Array.isArray(body.removeHeaders)) {
    route.removeHeaders = body.removeHeaders.filter((x): x is string => typeof x === "string").map((x) => x.trim().toLowerCase()).filter((x) => /^[a-z0-9-]+$/.test(x)).slice(0, 32);
  }
  if (typeof body.offlineTitle === "string") route.offlineTitle = body.offlineTitle.trim().slice(0, 120);
  if (body.maxBodyBytes !== undefined) {
    const n = Number(body.maxBodyBytes);
    if (!Number.isInteger(n) || (n !== 0 && (n < 1024 || n > 104_857_600))) throw Object.assign(new Error("maxBodyBytes must be 0 or 1024..104857600."), { code: "BAD_REQUEST" });
    route.maxBodyBytes = n;
  }
  if (body.timeoutMs !== undefined) {
    const n = Number(body.timeoutMs);
    if (!Number.isInteger(n) || (n !== 0 && (n < 500 || n > 120_000))) throw Object.assign(new Error("timeoutMs must be 0 or 500..120000."), { code: "BAD_REQUEST" });
    route.timeoutMs = n;
  }
  if (Array.isArray(body.allowedMethods)) {
    route.allowedMethods = [...new Set(body.allowedMethods.filter((x): x is string => typeof x === "string").map((x) => x.trim().toUpperCase()).filter((m) => ALLOWED_ROUTE_METHODS.has(m)))];
  }
  if (Array.isArray(body.blockedUserAgents)) {
    route.blockedUserAgents = body.blockedUserAgents.filter((x): x is string => typeof x === "string").map((x) => x.trim().slice(0, 128)).filter(Boolean).slice(0, 32);
  }
  if (Array.isArray(body.allowedCountries)) {
    route.allowedCountries = [...new Set(body.allowedCountries.filter((x): x is string => typeof x === "string").map((x) => x.trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)))].slice(0, 64);
  }
  if (body.addQuery && typeof body.addQuery === "object" && !Array.isArray(body.addQuery)) {
    const aq: Record<string, string> = {};
    let cnt = 0;
    for (const [k, v] of Object.entries(body.addQuery as Record<string, unknown>)) {
      if (cnt >= 20) break;
      const key = k.trim().slice(0, 64);
      if (!/^[A-Za-z0-9_.-]+$/.test(key) || typeof v !== "string") continue;
      aq[key] = v.slice(0, 512);
      cnt++;
    }
    route.addQuery = aq;
  }
  if (Array.isArray(body.stripQuery)) {
    route.stripQuery = body.stripQuery.filter((x): x is string => typeof x === "string").map((x) => x.trim().slice(0, 64)).filter((x) => /^[A-Za-z0-9_.-]+$/.test(x)).slice(0, 32);
  }
  if (Array.isArray(body.redactHeaders)) {
    route.redactHeaders = body.redactHeaders.filter((x): x is string => typeof x === "string").map((x) => x.trim().toLowerCase()).filter((x) => /^[a-z0-9-]+$/.test(x)).slice(0, 32);
  }
  if (body.circuitBreaker && typeof body.circuitBreaker === "object" && !Array.isArray(body.circuitBreaker)) {
    const cb = body.circuitBreaker as Record<string, unknown>;
    const ft = cb.failureThreshold !== undefined ? Number(cb.failureThreshold) : (route.circuitBreaker?.failureThreshold ?? 5);
    const cd = cb.cooldownSec !== undefined ? Number(cb.cooldownSec) : (route.circuitBreaker?.cooldownSec ?? 30);
    if (!Number.isInteger(ft) || ft < 1 || ft > 100) throw Object.assign(new Error("circuitBreaker.failureThreshold must be 1..100."), { code: "BAD_REQUEST" });
    if (!Number.isInteger(cd) || cd < 5 || cd > 3600) throw Object.assign(new Error("circuitBreaker.cooldownSec must be 5..3600."), { code: "BAD_REQUEST" });
    route.circuitBreaker = { enabled: !!cb.enabled, failureThreshold: ft, cooldownSec: cd };
  }
  if (body.cacheTtlSeconds !== undefined) {
    const n = Number(body.cacheTtlSeconds);
    if (!Number.isInteger(n) || n < 0 || n > 3600) throw Object.assign(new Error("cacheTtlSeconds must be an integer 0..3600."), { code: "BAD_REQUEST" });
    route.cacheTtlSeconds = n;
  }
  if (body.healthCheck && typeof body.healthCheck === "object" && !Array.isArray(body.healthCheck)) {
    const hc = body.healthCheck as Record<string, unknown>;
    const hp = typeof hc.path === "string" && hc.path.trim() ? hc.path.trim() : (route.healthCheck?.path ?? "/");
    if (!hp.startsWith("/") || hp.length > 256) throw Object.assign(new Error("healthCheck.path must start with '/'."), { code: "BAD_REQUEST" });
    const es = hc.expectedStatus !== undefined ? Number(hc.expectedStatus) : (route.healthCheck?.expectedStatus ?? 200);
    const iv = hc.intervalSec !== undefined ? Number(hc.intervalSec) : (route.healthCheck?.intervalSec ?? 60);
    if (!Number.isInteger(es) || es < 100 || es > 599) throw Object.assign(new Error("healthCheck.expectedStatus must be 100..599."), { code: "BAD_REQUEST" });
    if (!Number.isInteger(iv) || iv < 10 || iv > 3600) throw Object.assign(new Error("healthCheck.intervalSec must be 10..3600."), { code: "BAD_REQUEST" });
    route.healthCheck = { enabled: !!hc.enabled, path: hp, expectedStatus: es, intervalSec: iv };
  }
  route.policy.updatedAt = now;
}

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
  return cur.count > limit ? Math.max(1, Math.ceil((cur.resetAt - now) / 1000)) : 0;
}

export function buildCorsHeaders(route: RouteRow, origin: string | null): Record<string, string> {
  const cors = route.cors;
  if (!cors || !cors.enabled) return {};
  const origins = cors.origins || ["*"];
  const wildcard = origins.includes("*");
  let allowOrigin = "";
  if (wildcard && !cors.credentials) allowOrigin = "*";
  else if (origin && (wildcard || origins.some((o) => o.toLowerCase() === origin.toLowerCase()))) allowOrigin = origin;
  if (!allowOrigin) return {};
  const out: Record<string, string> = {
    "access-control-allow-origin": allowOrigin,
    "access-control-allow-methods": (cors.methods && cors.methods.length ? cors.methods : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]).join(", "),
    "access-control-allow-headers": "Content-Type, Authorization, X-Requested-With, X-Tmin-Share, X-Tmin-Access",
    "vary": "Origin",
  };
  if (cors.credentials && allowOrigin !== "*") out["access-control-allow-credentials"] = "true";
  return out;
}

export function applyRewritePrefix(rest: string, rewritePrefix: string | undefined): string {
  if (!rewritePrefix) return rest || "/";
  const p = rewritePrefix.replace(/\/+$/, "");
  if (!p) return rest || "/";
  if (!rest || rest === "/") return p;
  return p + (rest.startsWith("/") ? rest : "/" + rest);
}

export function stripHeadersRecord(headers: Record<string, string>, removeHeaders: string[] | undefined): void {
  if (!removeHeaders || removeHeaders.length === 0) return;
  const set = new Set(removeHeaders.map((h) => h.toLowerCase()));
  set.delete("x-request-id");
  for (const k of Object.keys(headers)) {
    if (set.has(k.toLowerCase())) delete headers[k];
  }
}

export function recordRouteStats(route: RouteRow, status: number, upBytes: number, downBytes: number): void {
  if (!route.stats) route.stats = { requestsCount: 0, errorCount: 0, upBytes: 0, downBytes: 0 };
  route.stats.requestsCount += 1;
  if (status >= 500) route.stats.errorCount += 1;
  route.stats.upBytes += upBytes;
  route.stats.downBytes += downBytes;
}
