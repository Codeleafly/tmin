/** Worker HTTP, config, auth context, usage, audit, and rate-limiter helpers. */
import { statusFor, type ErrorCode } from "../../../packages/shared/src/errors";
import type { WorkerConfig, WorkerEnv } from "./cf-types";
import type { WorkerStore, UserRow } from "./db";
import { sha256Hex, newId, newRequestId } from "./crypto";

export function loadWorkerConfig(env: WorkerEnv, requestOrigin: string): WorkerConfig {
  const num = (v: string | undefined, fallback: number) => {
    if (v === undefined || v === "") return fallback;
    const n = Number(v);
    return Number.isFinite(n) ? n : fallback;
  };
  const base = (env.PUBLIC_BASE_URL || requestOrigin).replace(/\/$/, "");
  let domain = env.PUBLIC_DOMAIN || "";
  if (!domain) {
    try {
      domain = new URL(base).host;
    } catch {
      domain = "localhost";
    }
  }
  const nodeEnv = env.NODE_ENV || "production";
  return {
    nodeEnv,
    publicBaseUrl: base,
    publicDomain: domain,
    sessionSecret: env.SESSION_SECRET || "dev-only-secret-not-for-production-0123456789",
    adminUsername: env.ADMIN_USERNAME || "admin",
    adminPassword: env.ADMIN_PASSWORD || "",
    adminEmail: env.ADMIN_EMAIL || "admin@example.com",
    requireApproval: (env.REQUIRE_APPROVAL ?? "true") !== "false",
    anonymousTtlSeconds: Math.min(7200, Math.max(1, num(env.ANONYMOUS_TUNNEL_TTL_SECONDS, 600))),
    anonymousMaxPerIp: Math.max(1, num(env.ANONYMOUS_MAX_PER_IP, 2)),
    anonymousAbuseBlockSeconds: Math.max(0, num(env.ANONYMOUS_ABUSE_BLOCK_SECONDS, 900)),
    anonymousMaxBodyBytes: Math.max(1024, num(env.ANONYMOUS_MAX_BODY_BYTES, 524288)),
    freeMaxConcurrentTunnels: Math.min(10, Math.max(1, num(env.FREE_MAX_CONCURRENT_TUNNELS, 3))),
    freeUploadLimitBytes: num(env.FREE_UPLOAD_LIMIT_BYTES, 1073741824),
    freeDownloadLimitBytes: num(env.FREE_DOWNLOAD_LIMIT_BYTES, 1073741824),
    usageWarnPercent: Math.min(99, Math.max(1, num(env.USAGE_WARN_PERCENT, 80))),
    requestTimeoutMs: Math.max(1000, num(env.REQUEST_TIMEOUT_MS, 30000)),
    maxConcurrentPerTunnel: Math.max(1, num(env.MAX_CONCURRENT_PER_TUNNEL, 50)),
    maxBodyBytes: Math.max(1024, num(env.MAX_BODY_BYTES, 10485760)),
    wsMaxFrameBytes: Math.max(1024, num(env.WS_MAX_FRAME_BYTES, 1048576)),
    wsMaxLifetimeSeconds: Math.max(60, num(env.WS_MAX_LIFETIME_SECONDS, 3600)),
    heartbeatIntervalMs: Math.max(5000, num(env.HEARTBEAT_INTERVAL_MS, 25000)),
    heartbeatTimeoutMs: Math.max(15000, num(env.HEARTBEAT_TIMEOUT_MS, 60000)),
    rateAuthPerMin: Math.max(1, num(env.RATE_AUTH_PER_MIN, 20)),
    rateApiPerMin: Math.max(1, num(env.RATE_API_PER_MIN, 300)),
    ratePublicPerMin: Math.max(1, num(env.RATE_PUBLIC_PER_MIN, 600)),
    inspectorEnabled: (env.INSPECTOR_ENABLED ?? "true") !== "false",
    inspectorMaxEntries: Math.min(2000, Math.max(50, num(env.INSPECTOR_MAX_ENTRIES, 500))),
    inspectorMaxBodyBytes: Math.min(65536, Math.max(256, num(env.INSPECTOR_MAX_BODY_BYTES, 4096))),
    webhookAllowPrivate: (env.WEBHOOK_ALLOW_PRIVATE ?? "false") === "true",
    maintenanceMode: (env.MAINTENANCE_MODE ?? "false") === "true",
  };
}

export const PAGE_CSP =
  "default-src 'self'; " +
  "style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; " +
  "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; " +
  "img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; " +
  "base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

export function jsonRes(status: number, body: unknown, requestId?: string, extraHeaders?: Record<string, string>): Response {
  const rid = requestId ?? newRequestId();
  const h = new Headers({
    "content-type": "application/json; charset=utf-8",
    "x-request-id": rid,
    "cache-control": "no-store",
    ...(extraHeaders || {}),
  });
  return new Response(JSON.stringify(body), { status, headers: h });
}

export function errRes(code: ErrorCode, message: string, requestId?: string, extraHeaders?: Record<string, string>): Response {
  const rid = requestId ?? newRequestId();
  return jsonRes(statusFor(code), { error: { code, message }, requestId: rid }, rid, extraHeaders);
}

export function htmlRes(html: string, status = 200, requestId?: string): Response {
  const h = new Headers({
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": PAGE_CSP,
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
  });
  if (requestId) h.set("x-request-id", requestId);
  return new Response(html, { status, headers: h });
}

export async function readJsonBody(req: Request, maxBytes: number): Promise<Record<string, unknown>> {
  const buf = new Uint8Array(await req.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw Object.assign(new Error("Request body too large."), { code: "PAYLOAD_TOO_LARGE" });
  }
  const raw = new TextDecoder().decode(buf);
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw Object.assign(new Error("Malformed JSON body."), { code: "BAD_REQUEST" });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw Object.assign(new Error("JSON body must be an object."), { code: "BAD_REQUEST" });
  }
  return parsed as Record<string, unknown>;
}

export function clientIp(req: Request): string {
  return (
    req.headers.get("cf-connecting-ip") ||
    req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "0.0.0.0"
  );
}

export const SESSION_COOKIE = "tmin_sid";
export const SESSION_TTL_MS = 7 * 24 * 3600 * 1000;

export function buildSessionCookie(secret: string, secure: boolean): string {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(secret)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}

export function clearSessionCookie(secure: boolean): string {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? "; Secure" : ""}`;
}

export function parseCookie(req: Request, name: string): string | null {
  const raw = req.headers.get("cookie");
  if (!raw) return null;
  for (const part of raw.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) {
      try {
        return decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

export type TokenScope = "tunnel" | "api" | "read" | "admin";
export const VALID_TOKEN_SCOPES = new Set<TokenScope>(["tunnel", "api", "read", "admin"]);

export interface AuthCtx {
  user: UserRow | null;
  via: "session" | "token" | null;
  tokenId: string | null;
  scopes: string[] | null;
}

export async function resolveBearerSecret(store: WorkerStore, secret: string, now = Date.now()): Promise<AuthCtx> {
  const empty: AuthCtx = { user: null, via: null, tokenId: null, scopes: null };
  if (!secret) return empty;
  const hash = await sha256Hex(secret);
  const tok = store.db.tokens.find((t) => t.tokenHash === hash);
  if (!tok || tok.revokedAt !== null) return empty;
  if (tok.expiresAt !== null && tok.expiresAt <= now) return empty;
  const user = store.db.users.find((u) => u.id === tok.userId);
  if (!user || user.status !== "active") return empty;
  tok.lastUsedAt = now;
  const scopes = Array.isArray(tok.scopes) && tok.scopes.length > 0 ? tok.scopes : ["tunnel", "api"];
  return { user, via: "token", tokenId: tok.id, scopes };
}

export async function resolveAuth(store: WorkerStore, req: Request, now = Date.now()): Promise<AuthCtx> {
  const empty: AuthCtx = { user: null, via: null, tokenId: null, scopes: null };
  const authz = req.headers.get("authorization");
  if (authz && authz.startsWith("Bearer ")) {
    return resolveBearerSecret(store, authz.slice(7).trim(), now);
  }
  const sid = parseCookie(req, SESSION_COOKIE);
  if (!sid) return empty;
  const hash = await sha256Hex(sid);
  const sess = store.db.sessions.find((s) => s.tokenHash === hash);
  if (!sess || sess.revokedAt !== null || sess.expiresAt <= now) return empty;
  const user = store.db.users.find((u) => u.id === sess.userId);
  if (!user || user.status === "suspended") return empty;
  return { user, via: "session", tokenId: null, scopes: null };
}

export function hasScope(ctx: AuthCtx, required: TokenScope): boolean {
  if (ctx.via !== "token") return true;
  const s = ctx.scopes || [];
  if (required === "read") return s.includes("read") || s.includes("api") || s.includes("admin");
  if (required === "api") return s.includes("api") || s.includes("admin");
  if (required === "tunnel") return s.includes("tunnel");
  if (required === "admin") return s.includes("admin");
  return false;
}

export function requireScope(ctx: AuthCtx, required: TokenScope): void {
  if (!hasScope(ctx, required)) {
    throw Object.assign(new Error(`Token missing required "${required}" scope.`), { code: "FORBIDDEN" });
  }
}

export function requireUser(ctx: AuthCtx): UserRow {
  if (!ctx.user) throw Object.assign(new Error("Authentication required."), { code: "NOT_AUTHENTICATED" });
  return ctx.user;
}

export function requireActiveUser(ctx: AuthCtx): UserRow {
  const u = requireUser(ctx);
  if (u.status === "pending") throw Object.assign(new Error("Account pending administrator approval."), { code: "ACCOUNT_PENDING" });
  if (u.status !== "active") throw Object.assign(new Error("Account suspended."), { code: "ACCOUNT_SUSPENDED" });
  return u;
}

export function requireAdmin(ctx: AuthCtx): UserRow {
  const u = requireActiveUser(ctx);
  if (u.role !== "admin") throw Object.assign(new Error("Administrator access required."), { code: "FORBIDDEN" });
  requireScope(ctx, "admin");
  return u;
}

export function publicUser(u: UserRow, cfg: WorkerConfig): Record<string, unknown> {
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    role: u.role,
    status: u.status,
    baseUrl: `${cfg.publicBaseUrl}/${u.usernameLower}`,
    uploadLimit: u.uploadLimit === 0 ? cfg.freeUploadLimitBytes : u.uploadLimit,
    downloadLimit: u.downloadLimit === 0 ? cfg.freeDownloadLimitBytes : u.downloadLimit,
    maxTunnels: u.maxTunnels === 0 ? cfg.freeMaxConcurrentTunnels : u.maxTunnels,
    totpEnabled: !!u.totp?.enabled,
    createdAt: u.createdAt,
  };
}

export function audit(store: WorkerStore, input: { actorId?: string | null; actor: string; action: string; target: string; result: string; ip: string }): void {
  store.db.audit.push({
    id: newId("aud"),
    at: Date.now(),
    actorId: input.actorId ?? null,
    actor: input.actor,
    action: input.action,
    target: input.target,
    result: input.result,
    ip: input.ip,
  });
  if (store.db.audit.length > 5000) store.db.audit.splice(0, store.db.audit.length - 5000);
}

export function dayKey(ms = Date.now()): string {
  return new Date(ms).toISOString().slice(0, 10);
}

export function addUsage(store: WorkerStore, userId: string, upBytes: number, downBytes: number, now = Date.now()): void {
  const day = dayKey(now);
  let row = store.db.usage.find((r) => r.userId === userId && r.day === day);
  if (!row) {
    row = { userId, day, up: 0, down: 0, updatedAt: now };
    store.db.usage.push(row);
  }
  row.up += upBytes;
  row.down += downBytes;
  row.updatedAt = now;
}

export function snapshotFor(store: WorkerStore, user: UserRow, cfg: WorkerConfig, now = Date.now()) {
  const day = dayKey(now);
  const row = store.db.usage.find((r) => r.userId === user.id && r.day === day);
  const d = new Date(now);
  const periodStart = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 0, 0, 0, 0)).toISOString();
  const periodEnd = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), 23, 59, 59, 999)).toISOString();
  if (user.role === "admin") {
    return { uploadUsed: row?.up ?? 0, downloadUsed: row?.down ?? 0, uploadLimit: -1, downloadLimit: -1, periodStart, periodEnd };
  }
  return {
    uploadUsed: row?.up ?? 0,
    downloadUsed: row?.down ?? 0,
    uploadLimit: user.uploadLimit === 0 ? cfg.freeUploadLimitBytes : user.uploadLimit,
    downloadLimit: user.downloadLimit === 0 ? cfg.freeDownloadLimitBytes : user.downloadLimit,
    periodStart,
    periodEnd,
  };
}

export function quotaBlockReason(snap: ReturnType<typeof snapshotFor>): "upload" | "download" | null {
  if (snap.uploadLimit < 0 && snap.downloadLimit < 0) return null;
  if (snap.uploadLimit > 0 && snap.uploadUsed >= snap.uploadLimit) return "upload";
  if (snap.downloadLimit > 0 && snap.downloadUsed >= snap.downloadLimit) return "download";
  return null;
}

export class RateLimiter {
  private hits = new Map<string, { count: number; resetAt: number }>();
  constructor(private maxPerMin: number) {}
  check(key: string): number {
    const now = Date.now();
    const cur = this.hits.get(key);
    if (!cur || cur.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + 60_000 });
      return 0;
    }
    cur.count += 1;
    if (cur.count > this.maxPerMin) return Math.ceil((cur.resetAt - now) / 1000);
    return 0;
  }
}
