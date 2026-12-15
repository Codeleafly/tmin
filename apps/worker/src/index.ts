/**
 * Cloudflare Worker entrypoint + TminHub Durable Object.
 * Serves static `web/` assets with template replacement + PAGE_CSP, and forwards
 * API, /tunnel WebSocket control plane, and public tunnel traffic to TminHub DO.
 */
import { extractSameOriginRefererPath, resolveTunnelPrefixFromPath, TUNNEL_CTX_COOKIE } from "../../../packages/shared/src/tunnelContext";
import type { CfDurableObjectState, WorkerEnv, WorkerConfig } from "./cf-types";
import { WorkerStore } from "./db";
import { loadWorkerConfig, jsonRes, errRes, htmlRes, clientIp, parseCookie, RateLimiter } from "./helpers";
import { handleWorkerAuth, authErr } from "./api-auth";
import { handleWorkerApi } from "./api-resources";
import { RealtimeHub } from "./api-chat";
import { TunnelHubRuntime } from "./tunnel";
import { buildOpenApi } from "../../server/src/api/openapi";
import { newRequestId } from "./crypto";

const VERSION = "1.0.1";

const SYSTEM_PREFIXES = new Set([
  "api", "admin", "dashboard", "docs", "login", "logout", "assets",
  "health", "ready", "metrics", "tunnel", "tunnels", "favicon",
  "register", "device", "pending", "chat",
]);

const PAGE_ROUTES: Record<string, string> = {
  "/": "/index.html",
  "/login": "/login.html",
  "/register": "/register.html",
  "/pending": "/pending.html",
  "/dashboard": "/dashboard.html",
  "/admin": "/admin.html",
  "/docs": "/docs.html",
  "/device": "/device.html",
  "/chat": "/chat.html",
};

function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) =>
    c === "&" ? "&amp;" : c === "<" ? "&lt;" : c === ">" ? "&gt;" : c === '"' ? "&quot;" : "&#39;",
  );
}

function renderTemplate(html: string, cfg: WorkerConfig): string {
  const base = cfg.publicBaseUrl.replace(/\/$/, "");
  return html
    .replaceAll("{{baseUrl}}", base)
    .replaceAll("{{anonTtlSeconds}}", String(cfg.anonymousTtlSeconds))
    .replaceAll("{{anonTtlMinutes}}", String(Math.max(1, Math.round(cfg.anonymousTtlSeconds / 60))))
    .replaceAll("{{version}}", VERSION);
}

export class TminHub {
  private store: WorkerStore | null = null;
  private rt: TunnelHubRuntime | null = null;
  private hub: RealtimeHub | null = null;
  private authLimiter: RateLimiter | null = null;
  private apiLimiter: RateLimiter | null = null;
  private pubLimiter: RateLimiter | null = null;
  private bootOrigin = "";

  constructor(private ctx: CfDurableObjectState, private env: WorkerEnv) {}

  private async ensureReady(origin: string): Promise<{ store: WorkerStore; cfg: WorkerConfig; rt: TunnelHubRuntime }> {
    const cfg = loadWorkerConfig(this.env, origin || this.bootOrigin);
    if (!this.store) {
      this.bootOrigin = origin;
      this.store = new WorkerStore(this.ctx.storage);
      await this.store.bootstrapAdmin(cfg);
      if (cfg.maintenanceMode && !this.store.db.settings.maintenanceMode) {
        this.store.db.settings.maintenanceMode = true;
        this.store.flush();
      }
      this.authLimiter = new RateLimiter(cfg.rateAuthPerMin);
      this.apiLimiter = new RateLimiter(cfg.rateApiPerMin);
      this.pubLimiter = new RateLimiter(cfg.ratePublicPerMin);
      this.hub = new RealtimeHub();
      this.rt = new TunnelHubRuntime(
        this.store,
        () => {
          const c = loadWorkerConfig(this.env, this.bootOrigin);
          this.store?.applyQuotas(c);
          return c;
        },
        async (routePath, rid, offlineTitle) => {
          const c = loadWorkerConfig(this.env, this.bootOrigin);
          this.store?.applyQuotas(c);
          const assetRes = await this.env.ASSETS.fetch(new Request(`${this.bootOrigin}/offline.html`));
          if (!assetRes.ok) return errRes("ROUTE_OFFLINE", offlineTitle || "Route has no live tunnel connected.", rid);
          const title = offlineTitle && offlineTitle.trim() ? offlineTitle.trim() : "Route offline";
          const rendered = renderTemplate(await assetRes.text(), c)
            .replaceAll("{{routePath}}", escapeHtml(routePath))
            .replaceAll("{{offlineTitle}}", escapeHtml(title));
          return htmlRes(rendered, 502, rid);
        },
        (p) => this.ctx.waitUntil(p),
        (ev, data, uid) => this.hub?.emitEvent(ev, data, uid ?? null),
      );
    }
    this.store.applyQuotas(cfg);
    if (this.ctx.storage.getAlarm) {
      const existing = await this.ctx.storage.getAlarm();
      if (existing === null) await this.ctx.storage.setAlarm(Date.now() + 6 * 3600_000);
    }
    return { store: this.store, cfg, rt: this.rt! };
  }

  async alarm(): Promise<void> {
    const origin = (this.env.PUBLIC_BASE_URL || "https://localhost").replace(/\/+$/, "");
    const { store, rt } = await this.ensureReady(origin);
    rt.sweep();
    store.pruneRetention(Date.now(), rt.liveIds());
    await store.flush();
    if (this.ctx.storage.setAlarm) {
      await this.ctx.storage.setAlarm(Date.now() + 6 * 3600_000);
    }
  }

  async fetch(req: Request): Promise<Response> {
    const requestId = newRequestId();
    try {
      const url = new URL(req.url);
      const { store, cfg, rt } = await this.ensureReady(url.origin);
      const path = url.pathname;
      const method = req.method.toUpperCase();

      if (method === "GET" && path === "/health") {
        return jsonRes(200, { ok: true, service: "tmin-worker", uptimeSeconds: 0 }, requestId);
      }
      if (method === "GET" && path === "/ready") {
        return jsonRes(200, { ready: true, users: store.db.users.length, maintenance: store.db.settings.maintenanceMode }, requestId);
      }
      if (method === "GET" && path === "/openapi.json") {
        return jsonRes(200, buildOpenApi(cfg.publicBaseUrl), requestId);
      }
      if (path === "/tunnel") {
        if ((req.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
          return errRes("BAD_REQUEST", "Use a WebSocket client at /tunnel.", requestId);
        }
        return rt.handleTunnelUpgrade(req);
      }
      if (path === "/api/v1/chat/ws" && (req.headers.get("upgrade") || "").toLowerCase() === "websocket") {
        return await this.hub!.handleChatWs(req, store, url);
      }
      if (path.startsWith("/api/")) {
        const ip = clientIp(req);
        const isAuth = path.startsWith("/api/v1/auth/");
        const retry = isAuth ? this.authLimiter!.check(`auth:${ip}`) : this.apiLimiter!.check(`api:${ip}`);
        if (retry > 0) return errRes("RATE_LIMITED", "Too many requests. Slow down.", requestId, { "retry-after": String(retry) });
        try {
          const authRes = await handleWorkerAuth(req, store, cfg, path, requestId);
          if (authRes) return authRes;
          const rtRes = await this.hub!.handleRoutes(req, store, url, requestId);
          if (rtRes) return rtRes;
          return await handleWorkerApi(req, store, cfg, rt, url, requestId, this.hub!);
        } catch (e) {
          return authErr(e, requestId);
        }
      }

      if (url.searchParams.get("tmin_console") !== "1") {
        const refPath = extractSameOriginRefererPath(req.headers.get("referer"), url.host);
        if (refPath) {
          const now = Date.now();
          const activeAnon = store.db.anonSessions.filter((s) => s.status === "active" && s.expiresAt > now).map((s) => s.pathToken);
          const tunPrefix = resolveTunnelPrefixFromPath(refPath, store.db.routes, activeAnon, SYSTEM_PREFIXES);
          if (tunPrefix && path !== tunPrefix && !path.startsWith(tunPrefix + "/")) {
            return new Response(null, {
              status: 307,
              headers: { location: `${tunPrefix}${path}${url.search}`, "cache-control": "no-store", "x-request-id": requestId },
            });
          }
        }
      }

      // Fallback static serving if a request with non-system Referer reached DO but wasn't a tunnel.
      if (method === "GET") {
        const page = path.startsWith("/docs/") ? PAGE_ROUTES["/docs"] : PAGE_ROUTES[path];
        if (page) {
          const assetRes = await this.env.ASSETS.fetch(new Request(`${url.origin}${page}`));
          if (assetRes.ok) return htmlRes(renderTemplate(await assetRes.text(), cfg), 200, requestId);
        }
        if (path.startsWith("/assets/")) {
          const assetRes = await this.env.ASSETS.fetch(req);
          if (assetRes.ok) {
            const h = new Headers(assetRes.headers);
            h.set("x-content-type-options", "nosniff");
            h.set("cache-control", "public, max-age=300");
            return new Response(assetRes.body, { status: 200, headers: h });
          }
          return errRes("NOT_FOUND", "Asset not found.", requestId);
        }
      }

      const first = path.split("/").filter(Boolean)[0]?.toLowerCase() || "";
      if (SYSTEM_PREFIXES.has(first)) return errRes("NOT_FOUND", "Not found.", requestId);

      const now = Date.now();
      const activeAnon = store.db.anonSessions.filter((s) => s.status === "active" && s.expiresAt > now).map((s) => s.pathToken);
      if (!resolveTunnelPrefixFromPath(path, store.db.routes, activeAnon, SYSTEM_PREFIXES)) {
        const ctxVal = parseCookie(req, TUNNEL_CTX_COOKIE);
        if (ctxVal) {
          const tunPrefix = resolveTunnelPrefixFromPath(ctxVal, store.db.routes, activeAnon, SYSTEM_PREFIXES);
          if (tunPrefix && path !== tunPrefix && !path.startsWith(tunPrefix + "/")) {
            return new Response(null, {
              status: 307,
              headers: { location: `${tunPrefix}${path}${url.search}`, "cache-control": "no-store", "x-request-id": requestId },
            });
          }
        }
      }

      const ip = clientIp(req);
      const retry = this.pubLimiter!.check(`pub:${ip}`);
      if (retry > 0) return errRes("RATE_LIMITED", "Too many requests. Slow down.", requestId, { "retry-after": String(retry) });
      return await rt.handlePublicRequest(req, url);
    } catch (e) {
      return authErr(e, requestId);
    }
  }
}

export default {
  async fetch(req: Request, env: WorkerEnv): Promise<Response> {
    try {
      const url = new URL(req.url);
      const path = url.pathname;
      const method = req.method.toUpperCase();
      const cfg = loadWorkerConfig(env, url.origin);

      // Static web console pages + assets served via Cloudflare Assets binding
      // unless Referer indicates navigation from a tunneled app page.
      const refPath = extractSameOriginRefererPath(req.headers.get("referer"), url.host);
      const refFirst = refPath ? (refPath.split("/").filter(Boolean)[0]?.toLowerCase() || "") : "";
      const fromTunnelRef = !!refFirst && !SYSTEM_PREFIXES.has(refFirst) && url.searchParams.get("tmin_console") !== "1";
      if (method === "GET" && !fromTunnelRef) {
        const page = path.startsWith("/docs/") ? PAGE_ROUTES["/docs"] : PAGE_ROUTES[path];
        if (page) {
          const assetRes = await env.ASSETS.fetch(new Request(`${url.origin}${page}`));
          if (assetRes.ok) {
            const html = renderTemplate(await assetRes.text(), cfg);
            return htmlRes(html, 200);
          }
        }
        if (path.startsWith("/assets/")) {
          const assetRes = await env.ASSETS.fetch(req);
          if (assetRes.ok) {
            const h = new Headers(assetRes.headers);
            h.set("x-content-type-options", "nosniff");
            h.set("cache-control", "public, max-age=300");
            return new Response(assetRes.body, { status: 200, headers: h });
          }
          return errRes("NOT_FOUND", "Asset not found.");
        }
      }

      // Route API, /health, /ready, /openapi.json, /tunnel, and public tunnel paths to global TminHub DO.
      const id = env.TMIN_HUB.idFromName("global");
      const stub = env.TMIN_HUB.get(id);
      return await stub.fetch(req);
    } catch {
      return errRes("INTERNAL_ERROR", "Internal error.");
    }
  },
};
