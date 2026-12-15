/**
 * Gateway resilience, request filtering, query transforms, circuit breaker, and bounded GET/HEAD micro-cache.
 */
import type { IncomingMessage } from "node:http";
import type { Store, RouteRow } from "../db/store";
import { emitWebhook } from "../api/webhooks";
import { emitEvent } from "../api/events";
import { pushNotification } from "../api/notifications";

export interface CircuitRuntimeState {
  state: "closed" | "open" | "half_open";
  failures: number;
  openedAt: number | null;
  nextAttemptAt: number | null;
  lastError: string | null;
}

const circuits = new Map<string, CircuitRuntimeState>();

export function getCircuitState(routeId: string, now = Date.now()): CircuitRuntimeState {
  const c = circuits.get(routeId);
  if (!c) return { state: "closed", failures: 0, openedAt: null, nextAttemptAt: null, lastError: null };
  if (c.state === "open" && c.nextAttemptAt !== null && now >= c.nextAttemptAt) {
    return { ...c, state: "half_open" };
  }
  return { ...c };
}

export function checkCircuit(route: RouteRow, now = Date.now()): { allowed: true } | { allowed: false; retryAfterSec: number } {
  if (!route.circuitBreaker?.enabled) return { allowed: true };
  const c = circuits.get(route.id);
  if (!c || c.state === "closed") return { allowed: true };
  if (c.state === "open" && c.nextAttemptAt !== null) {
    if (now < c.nextAttemptAt) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((c.nextAttemptAt - now) / 1000)) };
    }
    c.state = "half_open";
    return { allowed: true };
  }
  return { allowed: true };
}

export function recordCircuitSuccess(route: RouteRow): void {
  const c = circuits.get(route.id);
  if (c) {
    c.state = "closed";
    c.failures = 0;
    c.openedAt = null;
    c.nextAttemptAt = null;
    c.lastError = null;
  }
}

export function recordCircuitFailure(store: Store, route: RouteRow, reason: string, now = Date.now()): void {
  if (!route.circuitBreaker?.enabled) return;
  const threshold = Math.max(1, route.circuitBreaker.failureThreshold || 5);
  const cooldownMs = Math.max(5, route.circuitBreaker.cooldownSec || 30) * 1000;
  let c = circuits.get(route.id);
  if (!c) {
    c = { state: "closed", failures: 0, openedAt: null, nextAttemptAt: null, lastError: null };
    circuits.set(route.id, c);
  }
  c.failures += 1;
  c.lastError = reason;
  if (c.state === "half_open" || c.failures >= threshold) {
    const wasOpen = c.state === "open";
    c.state = "open";
    c.openedAt = now;
    c.nextAttemptAt = now + cooldownMs;
    if (!wasOpen) {
      const routePath = route.slot === 1 ? `/${route.usernameLower}` : `/${route.usernameLower}/${route.slot}`;
      emitWebhook(store, route.userId, "circuit.opened", { routeId: route.id, routePath, failures: c.failures, reason });
      emitEvent("circuit.opened", { routeId: route.id, routePath, failures: c.failures }, route.userId);
      pushNotification(
        store,
        route.userId,
        "circuit.opened",
        "Circuit breaker opened",
        `Route ${routePath} circuit opened after ${c.failures} upstream failures (${reason}).`,
        { routeId: route.id },
      );
    }
  }
}

export function resetCircuit(routeId: string): CircuitRuntimeState {
  circuits.delete(routeId);
  return getCircuitState(routeId);
}

// ---- Bounded LRU GET/HEAD Micro-Cache ----

interface CachedResponse {
  key: string;
  routeId: string;
  status: number;
  headers: Record<string, string | string[]>;
  body: Buffer;
  expiresAt: number;
}

const MAX_CACHE_ENTRIES = 200;
const MAX_CACHE_BODY_BYTES = 512 * 1024;
const responseCache = new Map<string, CachedResponse>();

export function canCacheRequest(route: RouteRow | null, method: string, req: IncomingMessage): boolean {
  if (!route || !route.cacheTtlSeconds || route.cacheTtlSeconds <= 0) return false;
  if (method !== "GET" && method !== "HEAD") return false;
  if (route.policy && route.policy.mode !== "public") return false;
  if (req.headers.authorization || req.headers.cookie || req.headers["x-tmin-access"] || req.headers["x-tmin-share"]) return false;
  return true;
}

export function getCachedResponse(routeId: string, pathKey: string, now = Date.now()): CachedResponse | null {
  const key = `${routeId}:${pathKey}`;
  const entry = responseCache.get(key);
  if (!entry) return null;
  if (entry.expiresAt <= now) {
    responseCache.delete(key);
    return null;
  }
  // Refresh LRU order.
  responseCache.delete(key);
  responseCache.set(key, entry);
  return entry;
}

export function setCachedResponse(
  route: RouteRow,
  pathKey: string,
  status: number,
  headers: Record<string, string | string[]>,
  chunks: Buffer[],
  now = Date.now(),
): void {
  const ttl = route.cacheTtlSeconds || 0;
  if (ttl <= 0 || status < 200 || status >= 400) return;
  if (headers["set-cookie"]) return;
  const cc = String(headers["cache-control"] || "").toLowerCase();
  if (cc.includes("no-store") || cc.includes("private")) return;
  const body = Buffer.concat(chunks);
  if (body.length > MAX_CACHE_BODY_BYTES) return;
  const key = `${route.id}:${pathKey}`;
  const storedHeaders: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (lk === "set-cookie" || lk === "x-request-id") continue;
    storedHeaders[k] = Array.isArray(v) ? [...v] : v;
  }
  if (responseCache.has(key)) responseCache.delete(key);
  responseCache.set(key, {
    key,
    routeId: route.id,
    status,
    headers: storedHeaders,
    body,
    expiresAt: now + ttl * 1000,
  });
  while (responseCache.size > MAX_CACHE_ENTRIES) {
    const oldest = responseCache.keys().next().value;
    if (oldest) responseCache.delete(oldest);
    else break;
  }
}

export function purgeRouteCache(routeId: string): number {
  let purged = 0;
  for (const [k, v] of responseCache) {
    if (v.routeId === routeId) {
      responseCache.delete(k);
      purged++;
    }
  }
  return purged;
}

// ---- Request Filtering & Query Transforms ----

export function isMethodAllowed(route: RouteRow, method: string): boolean {
  if (!route.allowedMethods || route.allowedMethods.length === 0) return true;
  return route.allowedMethods.includes(method.toUpperCase());
}

export function isUserAgentBlocked(route: RouteRow, uaHeader: string | string[] | undefined): boolean {
  if (!route.blockedUserAgents || route.blockedUserAgents.length === 0) return false;
  const ua = (Array.isArray(uaHeader) ? uaHeader.join(" ") : uaHeader || "").toLowerCase();
  if (!ua) return false;
  return route.blockedUserAgents.some((pat) => pat && ua.includes(pat.toLowerCase()));
}

export function isCountryAllowed(route: RouteRow, cfCountry: string | string[] | undefined, vercelCountry: string | string[] | undefined): boolean {
  if (!route.allowedCountries || route.allowedCountries.length === 0) return true;
  const raw = Array.isArray(cfCountry) ? cfCountry[0] : cfCountry || (Array.isArray(vercelCountry) ? vercelCountry[0] : vercelCountry) || "";
  const code = raw.trim().toUpperCase();
  if (!code || code === "XX" || code === "T1") return false;
  return route.allowedCountries.includes(code);
}

export function transformQueryString(rawUrl: string, stripQuery?: string[], addQuery?: Record<string, string>): string {
  const qIdx = rawUrl.indexOf("?");
  const rawSearch = qIdx >= 0 ? rawUrl.slice(qIdx + 1) : "";
  if ((!stripQuery || stripQuery.length === 0) && (!addQuery || Object.keys(addQuery).length === 0)) {
    return rawSearch ? `?${rawSearch}` : "";
  }
  const params = new URLSearchParams(rawSearch);
  if (stripQuery) {
    for (const k of stripQuery) params.delete(k);
  }
  if (addQuery) {
    for (const [k, v] of Object.entries(addQuery)) params.set(k, v);
  }
  const out = params.toString();
  return out ? `?${out}` : "";
}
