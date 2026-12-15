/**
 * Route serialization & validation for advanced route controls (slug, CORS, pause, rate limit, denylist, mock, rewrite, removeHeaders).
 */
import { isRecord, isValidSlug, normalizeSlug, generateRandomSlug, routePathFor, publicUrlFor, slugUrlFor } from "../../../../packages/shared/src/index";
import type { Store, RouteRow } from "../db/store";
import { sha256Hex } from "../auth/secrets";
import { sanitizeHeaderMap } from "../gateway/policy";
import { getCircuitState } from "../gateway/resilience";

const ALLOWED_CORS_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const ALLOWED_ROUTE_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export function safeRouteView(r: RouteRow, ownerName: string, base: string, online: boolean): Record<string, unknown> {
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
          shareTokens: (r.policy.shareTokens || []).map((t) => ({
            id: t.id, name: t.name, prefix: t.prefix, createdAt: t.createdAt, expiresAt: t.expiresAt,
          })),
          updatedAt: r.policy.updatedAt,
        }
      : { mode: "public", basicUser: null, hasSecret: false, allowlist: [], shareTokens: [], updatedAt: r.createdAt },
  };
}

export function validateRouteSlug(store: Store, userId: string, routeId: string, rawSlug: unknown): string | null {
  if (rawSlug === null || rawSlug === "") return null;
  if (typeof rawSlug !== "string") {
    throw Object.assign(new Error("slug must be a string or null."), { code: "BAD_REQUEST" });
  }
  const slug = normalizeSlug(rawSlug);
  if (!slug) return null;
  if (!isValidSlug(slug)) {
    throw Object.assign(new Error("Slug must be 2..32 chars, start with a letter, and use lowercase letters, digits, '-' or '_'."), { code: "BAD_REQUEST" });
  }
  const conflict = store.db.routes.find((r) => r.userId === userId && r.id !== routeId && r.slug === slug);
  if (conflict) {
    throw Object.assign(new Error(`Slug "${slug}" is already assigned to slot ${conflict.slot}.`), { code: "ROUTE_CONFLICT" });
  }
  return slug;
}

export function allocateRandomSlug(store: Store, userId: string, routeId: string): string {
  for (let i = 0; i < 10; i++) {
    const candidate = generateRandomSlug();
    if (!store.db.routes.some((r) => r.userId === userId && r.id !== routeId && r.slug === candidate)) {
      return candidate;
    }
  }
  return `${generateRandomSlug()}${Date.now().toString(36).slice(-3)}`;
}

export function applyRouteSettings(store: Store, route: RouteRow, body: Record<string, unknown>): void {
  const now = Date.now();
  const mode = body.mode;
  if (mode !== undefined && !["public", "basic", "bearer", "ip_allowlist", "share_token"].includes(String(mode))) {
    throw Object.assign(new Error("Invalid policy mode."), { code: "BAD_REQUEST" });
  }
  if (body.randomSlug === true) {
    route.slug = allocateRandomSlug(store, route.userId, route.id);
  } else if (body.slug !== undefined) {
    route.slug = validateRouteSlug(store, route.userId, route.id, body.slug);
  }
  if (!route.policy) route.policy = { mode: "public", updatedAt: now };
  if (mode) route.policy.mode = mode as NonNullable<RouteRow["policy"]>["mode"];
  if (typeof body.basicUser === "string") route.policy.basicUser = body.basicUser.trim().slice(0, 64);
  if (typeof body.secret === "string" && body.secret.trim()) {
    route.policy.secretHash = sha256Hex(body.secret.trim());
  }
  if (Array.isArray(body.allowlist)) {
    route.policy.allowlist = body.allowlist
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim())
      .filter(Boolean)
      .slice(0, 64);
  }
  if (typeof body.inspectorEnabled === "boolean") route.inspectorEnabled = body.inspectorEnabled;
  if (isRecord(body.customHeaders)) {
    route.customHeaders = {
      request: sanitizeHeaderMap(body.customHeaders.request),
      response: sanitizeHeaderMap(body.customHeaders.response),
    };
  }
  if (typeof body.paused === "boolean") route.paused = body.paused;
  if (typeof body.offlineMessage === "string") route.offlineMessage = body.offlineMessage.trim().slice(0, 500);
  if (body.rateLimitPerMin !== undefined) {
    const n = Number(body.rateLimitPerMin);
    if (!Number.isInteger(n) || n < 0 || n > 100_000) {
      throw Object.assign(new Error("rateLimitPerMin must be an integer 0..100000."), { code: "BAD_REQUEST" });
    }
    route.rateLimitPerMin = n;
  }
  if (Array.isArray(body.denylist)) {
    route.denylist = body.denylist
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim())
      .filter(Boolean)
      .slice(0, 64);
  }
  if (isRecord(body.cors)) {
    const origins = Array.isArray(body.cors.origins)
      ? body.cors.origins.filter((x): x is string => typeof x === "string").map((x) => x.trim()).filter(Boolean).slice(0, 32)
      : ["*"];
    const methods = Array.isArray(body.cors.methods)
      ? body.cors.methods.filter((x): x is string => typeof x === "string").map((x) => x.trim().toUpperCase()).filter((m) => ALLOWED_CORS_METHODS.has(m))
      : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    route.cors = {
      enabled: !!body.cors.enabled,
      origins: origins.length ? origins : ["*"],
      methods: methods.length ? methods : ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      credentials: !!body.cors.credentials,
    };
  }
  if (isRecord(body.mockResponse)) {
    const st = body.mockResponse.status !== undefined ? Number(body.mockResponse.status) : 200;
    if (!Number.isInteger(st) || st < 200 || st > 599) {
      throw Object.assign(new Error("mockResponse.status must be 200..599."), { code: "BAD_REQUEST" });
    }
    const ct = typeof body.mockResponse.contentType === "string" && body.mockResponse.contentType.trim()
      ? body.mockResponse.contentType.trim().slice(0, 128)
      : "application/json";
    const mBody = typeof body.mockResponse.body === "string" ? body.mockResponse.body.slice(0, 65536) : "";
    route.mockResponse = {
      enabled: !!body.mockResponse.enabled,
      status: st,
      contentType: ct,
      body: mBody,
    };
  }
  if (typeof body.rewritePrefix === "string") {
    const p = body.rewritePrefix.trim();
    if (p && (!p.startsWith("/") || p.includes("..") || p.length > 128)) {
      throw Object.assign(new Error("rewritePrefix must start with '/' and not contain '..'."), { code: "BAD_REQUEST" });
    }
    route.rewritePrefix = p.replace(/\/+$/, "");
  }
  if (Array.isArray(body.removeHeaders)) {
    route.removeHeaders = body.removeHeaders
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().toLowerCase())
      .filter((x) => /^[a-z0-9-]+$/.test(x))
      .slice(0, 32);
  }
  if (typeof body.offlineTitle === "string") route.offlineTitle = body.offlineTitle.trim().slice(0, 120);
  if (body.maxBodyBytes !== undefined) {
    const n = Number(body.maxBodyBytes);
    if (!Number.isInteger(n) || (n !== 0 && (n < 1024 || n > 104_857_600))) {
      throw Object.assign(new Error("maxBodyBytes must be 0 or 1024..104857600."), { code: "BAD_REQUEST" });
    }
    route.maxBodyBytes = n;
  }
  if (body.timeoutMs !== undefined) {
    const n = Number(body.timeoutMs);
    if (!Number.isInteger(n) || (n !== 0 && (n < 500 || n > 120_000))) {
      throw Object.assign(new Error("timeoutMs must be 0 or 500..120000."), { code: "BAD_REQUEST" });
    }
    route.timeoutMs = n;
  }
  if (Array.isArray(body.allowedMethods)) {
    route.allowedMethods = [...new Set(body.allowedMethods
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().toUpperCase())
      .filter((m) => ALLOWED_ROUTE_METHODS.has(m)))];
  }
  if (Array.isArray(body.blockedUserAgents)) {
    route.blockedUserAgents = body.blockedUserAgents
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().slice(0, 128))
      .filter(Boolean)
      .slice(0, 32);
  }
  if (Array.isArray(body.allowedCountries)) {
    route.allowedCountries = [...new Set(body.allowedCountries
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().toUpperCase())
      .filter((c) => /^[A-Z]{2}$/.test(c)))].slice(0, 64);
  }
  if (isRecord(body.addQuery)) {
    const aq: Record<string, string> = {};
    let cnt = 0;
    for (const [k, v] of Object.entries(body.addQuery)) {
      if (cnt >= 20) break;
      const key = k.trim().slice(0, 64);
      if (!/^[A-Za-z0-9_.-]+$/.test(key) || typeof v !== "string") continue;
      aq[key] = v.slice(0, 512);
      cnt++;
    }
    route.addQuery = aq;
  }
  if (Array.isArray(body.stripQuery)) {
    route.stripQuery = body.stripQuery
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().slice(0, 64))
      .filter((x) => /^[A-Za-z0-9_.-]+$/.test(x))
      .slice(0, 32);
  }
  if (Array.isArray(body.redactHeaders)) {
    route.redactHeaders = body.redactHeaders
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim().toLowerCase())
      .filter((x) => /^[a-z0-9-]+$/.test(x))
      .slice(0, 32);
  }
  if (isRecord(body.circuitBreaker)) {
    const ft = body.circuitBreaker.failureThreshold !== undefined ? Number(body.circuitBreaker.failureThreshold) : (route.circuitBreaker?.failureThreshold ?? 5);
    const cd = body.circuitBreaker.cooldownSec !== undefined ? Number(body.circuitBreaker.cooldownSec) : (route.circuitBreaker?.cooldownSec ?? 30);
    if (!Number.isInteger(ft) || ft < 1 || ft > 100) {
      throw Object.assign(new Error("circuitBreaker.failureThreshold must be 1..100."), { code: "BAD_REQUEST" });
    }
    if (!Number.isInteger(cd) || cd < 5 || cd > 3600) {
      throw Object.assign(new Error("circuitBreaker.cooldownSec must be 5..3600."), { code: "BAD_REQUEST" });
    }
    route.circuitBreaker = { enabled: !!body.circuitBreaker.enabled, failureThreshold: ft, cooldownSec: cd };
  }
  if (body.cacheTtlSeconds !== undefined) {
    const n = Number(body.cacheTtlSeconds);
    if (!Number.isInteger(n) || n < 0 || n > 3600) {
      throw Object.assign(new Error("cacheTtlSeconds must be an integer 0..3600."), { code: "BAD_REQUEST" });
    }
    route.cacheTtlSeconds = n;
  }
  if (isRecord(body.healthCheck)) {
    const hp = typeof body.healthCheck.path === "string" && body.healthCheck.path.trim()
      ? body.healthCheck.path.trim()
      : (route.healthCheck?.path ?? "/");
    if (!hp.startsWith("/") || hp.length > 256) {
      throw Object.assign(new Error("healthCheck.path must start with '/'."), { code: "BAD_REQUEST" });
    }
    const es = body.healthCheck.expectedStatus !== undefined ? Number(body.healthCheck.expectedStatus) : (route.healthCheck?.expectedStatus ?? 200);
    const iv = body.healthCheck.intervalSec !== undefined ? Number(body.healthCheck.intervalSec) : (route.healthCheck?.intervalSec ?? 60);
    if (!Number.isInteger(es) || es < 100 || es > 599) {
      throw Object.assign(new Error("healthCheck.expectedStatus must be 100..599."), { code: "BAD_REQUEST" });
    }
    if (!Number.isInteger(iv) || iv < 10 || iv > 3600) {
      throw Object.assign(new Error("healthCheck.intervalSec must be 10..3600."), { code: "BAD_REQUEST" });
    }
    route.healthCheck = { enabled: !!body.healthCheck.enabled, path: hp, expectedStatus: es, intervalSec: iv };
  }
  route.policy.updatedAt = now;
}
