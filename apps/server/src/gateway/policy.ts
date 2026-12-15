/**
 * Per-route access policies, custom headers, and opt-in redacted request inspector capture.
 * All enforcement is strictly server-side (AGENTS.md Rule 1).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { newId, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store, RouteRow, InspectorEntryRow } from "../db/store";
import { sha256Hex } from "../auth/secrets";
import { sendError } from "../http";
import { emitEvent } from "../api/events";

const REDACT_HEADERS = new Set([
  "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
  "x-tmin-share", "x-tmin-access", "proxy-authorization",
]);

const authFailures = new Map<string, { count: number; windowEnd: number; blockedUntil: number }>();

function checkAuthCooldown(routeId: string, ip: string, now = Date.now()): number {
  const rec = authFailures.get(`${routeId}:${ip}`);
  if (!rec) return 0;
  if (rec.blockedUntil > now) return Math.max(1, Math.ceil((rec.blockedUntil - now) / 1000));
  if (rec.windowEnd <= now) authFailures.delete(`${routeId}:${ip}`);
  return 0;
}

function recordAuthFailure(routeId: string, ip: string, now = Date.now()): number {
  const key = `${routeId}:${ip}`;
  let rec = authFailures.get(key);
  if (!rec || rec.windowEnd <= now) {
    rec = { count: 1, windowEnd: now + 60_000, blockedUntil: 0 };
    authFailures.set(key, rec);
    return 0;
  }
  rec.count += 1;
  if (rec.count >= 5) {
    rec.blockedUntil = now + 30_000;
    return 30;
  }
  return 0;
}

function clearAuthFailures(routeId: string, ip: string): void {
  authFailures.delete(`${routeId}:${ip}`);
}

function safeEqHex(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function ipToInt(ip: string): number | null {
  const clean = ip.replace(/^::ffff:/, "");
  const parts = clean.split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out = (out << 8) | n;
  }
  return out >>> 0;
}

export function ipMatchesRule(ip: string, rule: string): boolean {
  const cleanIp = ip.replace(/^::ffff:/, "").trim();
  const r = rule.trim();
  if (!r) return false;
  if (!r.includes("/")) return cleanIp === r.replace(/^::ffff:/, "");
  const [net, bitsRaw] = r.split("/");
  const bits = Number(bitsRaw);
  const ipNum = ipToInt(cleanIp);
  const netNum = ipToInt(net);
  if (ipNum === null || netNum === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipNum & mask) === (netNum & mask);
}

function parseCookiesMap(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    try {
      out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      undefined;
    }
  }
  return out;
}

/**
 * Enforce route access policy on HTTP request (or WS upgrade when res is null).
 * Returns true if allowed, false if rejected (and writes HTTP response when res != null).
 */
export function enforceRoutePolicy(
  req: IncomingMessage,
  res: ServerResponse | null,
  route: RouteRow,
  clientAddress: string,
  requestId: string,
): { allowed: boolean; status?: number; setShareCookie?: string } {
  if (route.denylist && route.denylist.some((rule) => ipMatchesRule(clientAddress, rule))) {
    if (res) sendError(res, "FORBIDDEN", "Client IP is blocked by this route's denylist.", undefined, requestId);
    return { allowed: false, status: 403 };
  }
  const policy = route.policy;
  if (!policy || policy.mode === "public") return { allowed: true };

  if (policy.mode === "basic" || policy.mode === "bearer" || policy.mode === "share_token") {
    const cooldown = checkAuthCooldown(route.id, clientAddress);
    if (cooldown > 0) {
      if (res) {
        res.setHeader("retry-after", String(cooldown));
        sendError(res, "RATE_LIMITED", "Too many failed authentication attempts. Try again shortly.", undefined, requestId);
      }
      return { allowed: false, status: 429 };
    }
  }

  if (policy.mode === "ip_allowlist") {
    const list = policy.allowlist || [];
    const ok = list.some((rule) => ipMatchesRule(clientAddress, rule));
    if (!ok) {
      if (res) sendError(res, "FORBIDDEN", "Client IP is not on this route's allowlist.", undefined, requestId);
      return { allowed: false, status: 403 };
    }
    return { allowed: true };
  }

  if (policy.mode === "basic") {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Basic ")) {
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
        const sep = decoded.indexOf(":");
        if (sep > 0) {
          const u = decoded.slice(0, sep);
          const p = decoded.slice(sep + 1);
          if ((!policy.basicUser || u === policy.basicUser) && policy.secretHash && safeEqHex(sha256Hex(p), policy.secretHash)) {
            clearAuthFailures(route.id, clientAddress);
            return { allowed: true };
          }
        }
      } catch {
        undefined;
      }
    }
    const retry = recordAuthFailure(route.id, clientAddress);
    if (retry > 0) {
      if (res) {
        res.setHeader("retry-after", String(retry));
        sendError(res, "RATE_LIMITED", "Too many failed authentication attempts. Try again shortly.", undefined, requestId);
      }
      return { allowed: false, status: 429 };
    }
    if (res) {
      res.setHeader("www-authenticate", 'Basic realm="tmin route"');
      sendError(res, "NOT_AUTHENTICATED", "Route requires Basic authentication.", undefined, requestId);
    }
    return { allowed: false, status: 401 };
  }

  if (policy.mode === "bearer") {
    const auth = req.headers.authorization || "";
    const hdr = typeof req.headers["x-tmin-access"] === "string" ? req.headers["x-tmin-access"] : "";
    const url = new URL(req.url || "/", "http://x");
    const q = url.searchParams.get("access_token") || "";
    const supplied = auth.startsWith("Bearer ") ? auth.slice(7).trim() : (hdr || q).trim();
    if (supplied && policy.secretHash && safeEqHex(sha256Hex(supplied), policy.secretHash)) {
      clearAuthFailures(route.id, clientAddress);
      return { allowed: true };
    }
    const retry = recordAuthFailure(route.id, clientAddress);
    if (retry > 0) {
      if (res) {
        res.setHeader("retry-after", String(retry));
        sendError(res, "RATE_LIMITED", "Too many failed authentication attempts. Try again shortly.", undefined, requestId);
      }
      return { allowed: false, status: 429 };
    }
    if (res) sendError(res, "NOT_AUTHENTICATED", "Valid route access token required.", undefined, requestId);
    return { allowed: false, status: 401 };
  }

  if (policy.mode === "share_token") {
    const url = new URL(req.url || "/", "http://x");
    const fromQuery = url.searchParams.get("tmin_share") || "";
    const fromHdr = typeof req.headers["x-tmin-share"] === "string" ? req.headers["x-tmin-share"] : "";
    const fromCookie = parseCookiesMap(req)[`tmin_share_${route.id}`] || "";
    const candidate = (fromQuery || fromHdr || fromCookie).trim();
    const now = Date.now();
    const tokens = policy.shareTokens || [];
    if (candidate) {
      const h = sha256Hex(candidate);
      const matched = tokens.find((t) => (t.expiresAt === null || t.expiresAt > now) && safeEqHex(t.hash, h));
      if (matched) {
        clearAuthFailures(route.id, clientAddress);
        return {
          allowed: true,
          setShareCookie: fromQuery
            ? `tmin_share_${route.id}=${encodeURIComponent(candidate)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`
            : undefined,
        };
      }
    }
    const retry = recordAuthFailure(route.id, clientAddress);
    if (retry > 0) {
      if (res) {
        res.setHeader("retry-after", String(retry));
        sendError(res, "RATE_LIMITED", "Too many failed authentication attempts. Try again shortly.", undefined, requestId);
      }
      return { allowed: false, status: 429 };
    }
    if (res) sendError(res, "FORBIDDEN", "Valid share token required (?tmin_share= or X-Tmin-Share).", undefined, requestId);
    return { allowed: false, status: 403 };
  }

  return { allowed: true };
}

export function sanitizeHeaderMap(raw: unknown): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out: Record<string, string> = {};
  const blocked = new Set(["host", "content-length", "transfer-encoding", "connection", "upgrade", "set-cookie"]);
  let count = 0;
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (count >= 20) break;
    const key = k.trim().toLowerCase();
    if (!/^[a-z0-9-]+$/.test(key) || key.length > 64 || blocked.has(key)) continue;
    if (typeof v !== "string") continue;
    out[key] = v.replace(/[\r\n]/g, "").slice(0, 512);
    count++;
  }
  return out;
}

export function redactInspectorHeaders(h: Record<string, string | string[]>, extraRedact?: string[]): Record<string, string> {
  const extra = extraRedact && extraRedact.length > 0 ? new Set(extraRedact.map((x) => x.toLowerCase())) : null;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    const lk = k.toLowerCase();
    out[k] = REDACT_HEADERS.has(lk) || (extra !== null && extra.has(lk)) ? "[redacted]" : (Array.isArray(v) ? v.join(", ") : String(v)).slice(0, 1024);
  }
  return out;
}

function previewText(buf: Buffer, contentType: string | undefined, maxBytes: number): string {
  if (buf.length === 0) return "";
  const ct = (contentType || "").toLowerCase();
  const isText = !ct || ct.includes("json") || ct.includes("text") || ct.includes("xml") || ct.includes("form") || ct.includes("javascript");
  if (!isText) return `[binary ${buf.length} bytes]`;
  return buf.subarray(0, maxBytes).toString("utf8");
}

export function captureInspectorEntry(
  store: Store,
  cfg: AppConfig,
  route: RouteRow,
  entry: {
    requestId: string;
    tunnelId: string;
    method: string;
    path: string;
    status: number;
    ms: number;
    clientIp: string;
    reqHeaders: Record<string, string>;
    resHeaders: Record<string, string | string[]>;
    reqBody: Buffer;
    resChunks: Buffer[];
    upBytes: number;
    downBytes: number;
  },
): void {
  if (!cfg.inspectorEnabled || !route.inspectorEnabled) return;
  const resBuf = Buffer.concat(entry.resChunks);
  const row: InspectorEntryRow = {
    id: newId("insp"),
    at: Date.now(),
    requestId: entry.requestId,
    tunnelId: entry.tunnelId,
    routeId: route.id,
    userId: route.userId,
    method: entry.method,
    path: entry.path.slice(0, 512),
    status: entry.status,
    ms: entry.ms,
    clientIp: entry.clientIp,
    reqHeaders: redactInspectorHeaders(entry.reqHeaders, route.redactHeaders),
    resHeaders: redactInspectorHeaders(entry.resHeaders, route.redactHeaders),
    reqPreview: previewText(entry.reqBody, entry.reqHeaders["content-type"], cfg.inspectorMaxBodyBytes),
    resPreview: previewText(resBuf, String(entry.resHeaders["content-type"] || ""), cfg.inspectorMaxBodyBytes),
    upBytes: entry.upBytes,
    downBytes: entry.downBytes,
    replayable: entry.reqBody.length <= cfg.inspectorMaxBodyBytes,
  };
  store.db.inspector.push(row);
  if (store.db.inspector.length > cfg.inspectorMaxEntries) {
    let over = store.db.inspector.length - cfg.inspectorMaxEntries;
    for (let i = 0; i < store.db.inspector.length && over > 0; ) {
      if (!store.db.inspector[i].pinned) {
        store.db.inspector.splice(i, 1);
        over--;
      } else {
        i++;
      }
    }
    if (store.db.inspector.length > cfg.inspectorMaxEntries) {
      store.db.inspector.splice(0, store.db.inspector.length - cfg.inspectorMaxEntries);
    }
  }
  store.markDirty();
  emitEvent("inspector.request", {
    id: row.id, routeId: row.routeId, method: row.method, path: row.path, status: row.status, ms: row.ms, at: row.at,
  }, route.userId);
}
