/**
 * Worker-side per-route access policies, custom headers, inspector capture, and webhooks.
 */
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore, RouteRow, WebhookRow } from "./db";
import { sha256Hex, hmacSha256Hex, timingSafeEq, newId } from "./crypto";
import { errRes, parseCookie } from "./helpers";

const REDACT_HEADERS = new Set([
  "authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
  "x-tmin-share", "x-tmin-access", "proxy-authorization",
]);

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

function ipMatchesRule(ip: string, rule: string): boolean {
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

export async function enforceRoutePolicy(
  req: Request,
  route: RouteRow,
  clientAddress: string,
  requestId: string,
): Promise<{ allowed: true; setShareCookie?: string } | { allowed: false; response: Response; status: number }> {
  const policy = route.policy;
  if (!policy || policy.mode === "public") return { allowed: true };

  if (policy.mode === "ip_allowlist") {
    const ok = (policy.allowlist || []).some((rule) => ipMatchesRule(clientAddress, rule));
    if (!ok) {
      return { allowed: false, status: 403, response: errRes("FORBIDDEN", "Client IP is not on this route's allowlist.", requestId) };
    }
    return { allowed: true };
  }

  if (policy.mode === "basic") {
    const auth = req.headers.get("authorization") || "";
    if (auth.startsWith("Basic ")) {
      try {
        const decoded = atob(auth.slice(6).trim());
        const sep = decoded.indexOf(":");
        if (sep > 0) {
          const u = decoded.slice(0, sep);
          const p = decoded.slice(sep + 1);
          if ((!policy.basicUser || u === policy.basicUser) && policy.secretHash && timingSafeEq(await sha256Hex(p), policy.secretHash)) {
            return { allowed: true };
          }
        }
      } catch {
        undefined;
      }
    }
    return {
      allowed: false,
      status: 401,
      response: errRes("NOT_AUTHENTICATED", "Route requires Basic authentication.", requestId, { "www-authenticate": 'Basic realm="tmin route"' }),
    };
  }

  if (policy.mode === "bearer") {
    const auth = req.headers.get("authorization") || "";
    const hdr = req.headers.get("x-tmin-access") || "";
    const q = new URL(req.url).searchParams.get("access_token") || "";
    const supplied = auth.startsWith("Bearer ") ? auth.slice(7).trim() : (hdr || q).trim();
    if (supplied && policy.secretHash && timingSafeEq(await sha256Hex(supplied), policy.secretHash)) {
      return { allowed: true };
    }
    return { allowed: false, status: 401, response: errRes("NOT_AUTHENTICATED", "Valid route access token required.", requestId) };
  }

  if (policy.mode === "share_token") {
    const url = new URL(req.url);
    const fromQuery = url.searchParams.get("tmin_share") || "";
    const fromHdr = req.headers.get("x-tmin-share") || "";
    const fromCookie = parseCookie(req, `tmin_share_${route.id}`) || "";
    const candidate = (fromQuery || fromHdr || fromCookie).trim();
    const now = Date.now();
    if (candidate) {
      const h = await sha256Hex(candidate);
      const matched = (policy.shareTokens || []).find((t) => (t.expiresAt === null || t.expiresAt > now) && timingSafeEq(t.hash, h));
      if (matched) {
        return {
          allowed: true,
          setShareCookie: fromQuery
            ? `tmin_share_${route.id}=${encodeURIComponent(candidate)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`
            : undefined,
        };
      }
    }
    return { allowed: false, status: 403, response: errRes("FORBIDDEN", "Valid share token required (?tmin_share= or X-Tmin-Share).", requestId) };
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

export function redactInspectorHeaders(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    out[k] = REDACT_HEADERS.has(k.toLowerCase()) ? "[redacted]" : v.slice(0, 1024);
  }
  return out;
}

function previewBytes(bytes: Uint8Array, ct: string | undefined, maxBytes: number): string {
  if (bytes.byteLength === 0) return "";
  const l = (ct || "").toLowerCase();
  const isText = !l || l.includes("json") || l.includes("text") || l.includes("xml") || l.includes("form") || l.includes("javascript");
  if (!isText) return `[binary ${bytes.byteLength} bytes]`;
  return new TextDecoder().decode(bytes.subarray(0, maxBytes));
}

export function captureInspectorEntry(
  store: WorkerStore,
  cfg: WorkerConfig,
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
    resHeaders: Record<string, string>;
    reqBody: Uint8Array;
    resBody: Uint8Array;
    upBytes: number;
    downBytes: number;
  },
): void {
  if (!cfg.inspectorEnabled || !route.inspectorEnabled) return;
  store.db.inspector.push({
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
    reqHeaders: redactInspectorHeaders(entry.reqHeaders),
    resHeaders: redactInspectorHeaders(entry.resHeaders),
    reqPreview: previewBytes(entry.reqBody, entry.reqHeaders["content-type"], cfg.inspectorMaxBodyBytes),
    resPreview: previewBytes(entry.resBody, entry.resHeaders["content-type"], cfg.inspectorMaxBodyBytes),
    upBytes: entry.upBytes,
    downBytes: entry.downBytes,
    replayable: entry.reqBody.byteLength <= cfg.inspectorMaxBodyBytes,
  });
  if (store.db.inspector.length > cfg.inspectorMaxEntries) {
    store.db.inspector.splice(0, store.db.inspector.length - cfg.inspectorMaxEntries);
  }
}

export const WEBHOOK_EVENTS = new Set([
  "tunnel.online", "tunnel.offline", "quota.exceeded", "route.policy_denied", "webhook.test",
]);

function isPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h === "::1" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^127\.|^10\.|^192\.168\.|^169\.254\.|^0\./.test(h)) return true;
  const m = h.match(/^172\.(\d+)\./);
  return !!(m && Number(m[1]) >= 16 && Number(m[1]) <= 31);
}

export function validateWebhookUrl(raw: string, allowPrivate: boolean): { ok: true; url: string } | { ok: false; message: string } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, message: "Invalid webhook URL." };
  }
  if (u.protocol !== "https:" && (!allowPrivate || u.protocol !== "http:")) {
    return { ok: false, message: allowPrivate ? "Use http:// or https://." : "Webhook URL must use https:// in production." };
  }
  if (!allowPrivate && isPrivateHost(u.hostname)) {
    return { ok: false, message: "Private/loopback webhook destinations are blocked in production." };
  }
  return { ok: true, url: u.toString() };
}

export async function deliverWebhook(store: WorkerStore, hook: WebhookRow, event: string, payload: Record<string, unknown>): Promise<number> {
  const body = JSON.stringify({ event, at: Date.now(), data: payload });
  const sig = await hmacSha256Hex(hook.secret, body);
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 5000);
    const res = await fetch(hook.url, {
      method: "POST",
      headers: { "content-type": "application/json", "x-tmin-event": event, "x-tmin-signature": `sha256=${sig}` },
      body,
      signal: ctrl.signal,
    });
    clearTimeout(timer);
    hook.lastDeliveryAt = Date.now();
    hook.lastStatus = res.status;
    store.flush();
    return res.status;
  } catch {
    hook.lastDeliveryAt = Date.now();
    hook.lastStatus = 0;
    store.flush();
    return 0;
  }
}

export function emitWebhook(store: WorkerStore, userId: string, event: string, payload: Record<string, unknown>, waitUntil?: (p: Promise<unknown>) => void): void {
  const hooks = store.db.webhooks.filter((w) => w.userId === userId && w.enabled && w.events.includes(event));
  for (const h of hooks) {
    const p = deliverWebhook(store, h, event, payload);
    if (waitUntil) waitUntil(p);
  }
}
