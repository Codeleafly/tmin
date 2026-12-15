import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createSecureServer, createServer as createH2Server, type Http2ServerRequest, type Http2ServerResponse, type ServerHttp2Session } from "node:http2";
import { readFileSync } from "node:fs";
import { WebSocketServer } from "ws";
import { loadConfig, newRequestId, extractSameOriginRefererPath, resolveTunnelPrefixFromPath, TUNNEL_CTX_COOKIE } from "../../../packages/shared/src/index";
import { Store } from "./db/store";
import { logger } from "./logger";
import { bootstrapAdmin } from "./auth/users";
import { handleTunnelSocket } from "./tunnels/handler";
import { closeAllTcpTunnels } from "./tunnels/tcp";
import { handlePublicRequest, handlePublicUpgrade, SYSTEM_PREFIXES } from "./gateway/router";
import { handleAuth } from "./api/auth";
import { handleApi } from "./api/resources";
import { handleAdmin } from "./api/admin";
import { handleInspector } from "./api/inspector";
import { handleWebhooks } from "./api/webhooks";
import { handleChat, handleChatUpgrade, closeAllChatClients } from "./api/chat";
import { handleEvents, closeAllEvents } from "./api/events";
import { handleCollaborators } from "./api/collaborators";
import { handleAnalytics } from "./api/analytics";
import { handleNotifications } from "./api/notifications";
import { buildOpenApi } from "./api/openapi";
import { sendJson, sendError, clientIp, parseCookies } from "./http";
import { servePage, serveAsset, pageFor } from "./web/static";
import { handleDevice } from "./api/device";
import { recoverAfterRestart, startSweeper } from "./sweeper";
import { RateLimiter } from "./middleware/ratelimit";

export interface Started {
  port: number;
  close: () => Promise<void>;
  store: Store;
  cfg: ReturnType<typeof loadConfig>;
}

export async function start(): Promise<Started> {
  const cfg = loadConfig();
  const store = await Store.open(cfg.dataDir, cfg.dataFile);
  // Restore persisted admin quota overrides if present.
  const q = store.db.settings.quotas;
  if (q) {
    if (typeof q.freeMaxConcurrentTunnels === "number") cfg.freeMaxConcurrentTunnels = q.freeMaxConcurrentTunnels;
    if (typeof q.freeUploadLimitBytes === "number") cfg.freeUploadLimitBytes = q.freeUploadLimitBytes;
    if (typeof q.freeDownloadLimitBytes === "number") cfg.freeDownloadLimitBytes = q.freeDownloadLimitBytes;
    if (typeof q.anonymousTtlSeconds === "number") cfg.anonymousTtlSeconds = q.anonymousTtlSeconds;
    if (typeof q.usageWarnPercent === "number") cfg.usageWarnPercent = q.usageWarnPercent;
  }
  recoverAfterRestart(store);
  await bootstrapAdmin(store, cfg);
  // MAINTENANCE_MODE=true starts the server closed to public tunnel traffic
  // (admin API and /health stay up so it can be turned off again).
  if (cfg.maintenanceMode && !store.db.settings.maintenanceMode) {
    store.db.settings.maintenanceMode = true;
    store.markDirty();
    logger.info("maintenance mode enabled from MAINTENANCE_MODE env", {});
  }
  startSweeper(store, cfg);

  const authLimiter = new RateLimiter(cfg.rateAuthPerMin);
  const apiLimiter = new RateLimiter(cfg.rateApiPerMin);
  const publicLimiter = new RateLimiter(cfg.ratePublicPerMin);
  const tunnelConnLimiter = new RateLimiter(Math.max(cfg.rateAuthPerMin, 30));
  setInterval(() => {
    authLimiter.sweep();
    apiLimiter.sweep();
    publicLimiter.sweep();
    tunnelConnLimiter.sweep();
  }, 60_000).unref?.();

  const onReq = (req: IncomingMessage | Http2ServerRequest, res: ServerResponse | Http2ServerResponse) => {
    void handle(req as IncomingMessage, res as ServerResponse).catch((e: unknown) => {
      const code = ((e as { code?: string }).code ?? "INTERNAL_ERROR") as Parameters<typeof sendError>[1];
      if (!res.headersSent) {
        if (code === "INTERNAL_ERROR") logger.error("request failed", { err: String((e as Error).stack || e) });
        sendError(res as ServerResponse, code, code === "INTERNAL_ERROR" && cfg.nodeEnv === "production" ? "Internal error." : (e as Error).message);
      } else {
        try {
          res.end();
        } catch {
          undefined;
        }
      }
    });
  };

  const h2Sessions = new Set<ServerHttp2Session>();
  const server = cfg.http2Enabled
    ? (cfg.tlsCertFile && cfg.tlsKeyFile
        ? createSecureServer({ cert: readFileSync(cfg.tlsCertFile), key: readFileSync(cfg.tlsKeyFile), allowHTTP1: true }, onReq)
        : createH2Server(onReq))
    : createServer(onReq);

  if (cfg.http2Enabled) {
    server.on("session", (sess: ServerHttp2Session) => {
      h2Sessions.add(sess);
      sess.once("close", () => h2Sessions.delete(sess));
    });
  } else {
    (server as import("node:http").Server).requestTimeout = Math.max(cfg.requestTimeoutMs + 15_000, 45_000);
    (server as import("node:http").Server).headersTimeout = 30_000;
  }

  const tunnelWss = new WebSocketServer({ noServer: true, maxPayload: 2 * 1024 * 1024 });
  const publicWss = new WebSocketServer({ noServer: true, maxPayload: 2 * 1024 * 1024 });
  const chatWss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

  server.on("upgrade", (req, socket, head) => {
    const url = req.url || "/";
    const pathname = url.split("?")[0];
    const ip = clientIp(req as IncomingMessage, cfg.trustProxy);
    if (pathname === "/tunnel") {
      // Connection-establishment rate limit per IP (abuse control for the control plane).
      const retry = tunnelConnLimiter.check(`conn:${ip}`);
      if (retry > 0) {
        socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
        socket.destroy();
        return;
      }
      tunnelWss.handleUpgrade(req, socket, head, (ws) => {
        handleTunnelSocket(ws, { store, cfg }, ip);
      });
      return;
    }
    if (pathname === "/api/v1/chat/ws") {
      chatWss.handleUpgrade(req, socket, head, (ws) => {
        handleChatUpgrade(ws, req as IncomingMessage, store);
      });
      return;
    }
    const { Socket } = require("node:net") as typeof import("node:net");
    handlePublicUpgrade(req as IncomingMessage, socket as InstanceType<typeof Socket>, head, { store, cfg }, publicWss);
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const requestId = newRequestId();
    const method = (req.method || "GET").toUpperCase();
    const rawUrl = req.url || "/";
    const [pathnameRaw, queryRaw] = rawUrl.split("?");
    const query = new URLSearchParams(queryRaw || "");
    let pathname = pathnameRaw;
    try {
      pathname = decodeURI(pathnameRaw);
    } catch {
      sendError(res, "BAD_REQUEST", "Undecodable path.", undefined, requestId);
      return;
    }
    const first = pathname.split("/").filter(Boolean)[0]?.toLowerCase() || "";

    // 1. Observability (public, no secrets).
    if (method === "GET" && pathname === "/health") {
      sendJson(res, 200, { ok: true, service: "tmin", uptimeSeconds: Math.floor(process.uptime()) }, requestId);
      return;
    }
    if (method === "GET" && pathname === "/ready") {
      sendJson(res, 200, { ready: true, users: store.db.users.length, maintenance: store.db.settings.maintenanceMode }, requestId);
      return;
    }
    // 2. WebSocket control plane is upgrade-only.
    if (pathname === "/tunnel") {
      sendError(res, "BAD_REQUEST", "Use a WebSocket client at /tunnel.", undefined, requestId);
      return;
    }
    // 3. API.
    if (pathname.startsWith("/api/")) {
      const ip = clientIp(req, cfg.trustProxy);
      const isAuth = pathname.startsWith("/api/v1/auth/");
      const retry = isAuth ? authLimiter.check(`auth:${ip}`) : apiLimiter.check(`api:${ip}`);
      if (retry > 0) {
        res.setHeader("retry-after", String(retry));
        sendError(res, "RATE_LIMITED", "Too many requests. Slow down.", undefined, requestId);
        return;
      }
      if (await handleAuth(req, res, store, cfg, pathname, requestId)) return;
      if (await handleDevice(req, res, store, cfg, pathname, requestId)) return;
      if (await handleNotifications(req, res, store, pathname, query, requestId)) return;
      if (await handleAnalytics(req, res, store, pathname, query, requestId)) return;
      if (await handleCollaborators(req, res, store, cfg, pathname, requestId)) return;
      if (await handleApi(req, res, store, cfg, pathname, requestId)) return;
      if (await handleInspector(req, res, store, cfg, pathname, query, requestId)) return;
      if (await handleWebhooks(req, res, store, cfg, pathname, requestId)) return;
      if (await handleChat(req, res, store, cfg, pathname, query, requestId)) return;
      if (await handleEvents(req, res, store, pathname, query, requestId)) return;
      if (await handleAdmin(req, res, store, cfg, pathname, query, requestId)) return;
      if (method === "GET" && pathname === "/api/v1/openapi.json") {
        sendJson(res, 200, buildOpenApi(cfg.publicBaseUrl), requestId);
        return;
      }
      sendError(res, "NOT_FOUND", "Unknown API endpoint.", undefined, requestId);
      return;
    }
    if (method === "GET" && pathname === "/openapi.json") {
      const spec = JSON.stringify(buildOpenApi(cfg.publicBaseUrl), null, 2);
      res.writeHead(200, {
        "content-type": "application/json; charset=utf-8",
        "content-length": Buffer.byteLength(spec),
        "x-request-id": requestId,
        "cache-control": "no-store",
      });
      res.end(spec);
      return;
    }
    // 3b. Tunnel-originated browser navigation/subresource fix (e.g. clicking /admin inside a tunneled app).
    if (query.get("tmin_console") !== "1") {
      const refPath = extractSameOriginRefererPath(req.headers.referer, req.headers.host);
      if (refPath) {
        const now = Date.now();
        const activeAnon = store.db.anonSessions.filter((s) => s.status === "active" && s.expiresAt > now).map((s) => s.pathToken);
        const tunPrefix = resolveTunnelPrefixFromPath(refPath, store.db.routes, activeAnon, SYSTEM_PREFIXES);
        if (tunPrefix && pathname !== tunPrefix && !pathname.startsWith(tunPrefix + "/")) {
          res.writeHead(307, { location: `${tunPrefix}${rawUrl}`, "cache-control": "no-store", "x-request-id": requestId });
          res.end();
          return;
        }
      }
    }
    // 4. Web UI — static pages from web/ (Tailwind CDN + /assets JS, no build step).
    if (method === "GET") {
      const page = pathname.startsWith("/docs/") ? pageFor("/docs") : pageFor(pathname);
      if (page && servePage(res, page, cfg)) return;
      if (pathname.startsWith("/assets/")) {
        if (serveAsset(res, pathname.slice("/assets/".length), requestId)) return;
        sendError(res, "NOT_FOUND", "Asset not found.", undefined, requestId);
        return;
      }
    }
    // 5. Reserved/system paths never forward to tunnels.
    if (SYSTEM_PREFIXES.has(first)) {
      sendError(res, "NOT_FOUND", "Not found.", undefined, requestId);
      return;
    }
    // 5b. Tunnel context cookie fallback when Referer was omitted on sub-resources (e.g. /static/app.js).
    const now = Date.now();
    const activeAnon = store.db.anonSessions.filter((s) => s.status === "active" && s.expiresAt > now).map((s) => s.pathToken);
    if (!resolveTunnelPrefixFromPath(pathname, store.db.routes, activeAnon, SYSTEM_PREFIXES)) {
      const ctxVal = parseCookies(req)[TUNNEL_CTX_COOKIE];
      if (ctxVal) {
        const tunPrefix = resolveTunnelPrefixFromPath(ctxVal, store.db.routes, activeAnon, SYSTEM_PREFIXES);
        if (tunPrefix && pathname !== tunPrefix && !pathname.startsWith(tunPrefix + "/")) {
          res.writeHead(307, { location: `${tunPrefix}${rawUrl}`, "cache-control": "no-store", "x-request-id": requestId });
          res.end();
          return;
        }
      }
    }
    // 6. Public gateway (tunnel traffic) with its own rate budget.
    const ip = clientIp(req, cfg.trustProxy);
    const retry = publicLimiter.check(`pub:${ip}`);
    if (retry > 0) {
      res.setHeader("retry-after", String(retry));
      sendError(res, "RATE_LIMITED", "Too many requests. Slow down.", undefined, requestId);
      return;
    }
    await handlePublicRequest(req, res, { store, cfg });
  }

  await new Promise<void>((resolve) => server.listen(cfg.port, cfg.host, resolve));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : cfg.port;
  logger.info(`tmin listening on ${cfg.host}:${port}`, { base: cfg.publicBaseUrl });

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    closeAllTcpTunnels();
    closeAllEvents();
    closeAllChatClients();
    for (const c of chatWss.clients) {
      try {
        c.terminate();
      } catch {
        undefined;
      }
    }
    for (const c of tunnelWss.clients) {
      try {
        c.terminate();
      } catch {
        undefined;
      }
    }
    for (const c of publicWss.clients) {
      try {
        c.terminate();
      } catch {
        undefined;
      }
    }
    const { allLive } = await import("./tunnels/registry");
    for (const t of allLive()) {
      try {
        t.ws.terminate();
      } catch {
        undefined;
      }
    }
    for (const sess of h2Sessions) {
      try {
        sess.destroy();
      } catch {
        undefined;
      }
    }
    (server as { closeAllConnections?: () => void }).closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await store.close();
  };

  const shutdown = (sig: string) => {
    logger.info(`shutdown (${sig}): draining`, {});
    closeAllTcpTunnels();
    server.close(() => {
      void (async () => {
        // Ask tunnels to drain, then force-close after the drain window.
        const { allLive } = await import("./tunnels/registry");
        for (const t of allLive()) {
          try {
            t.ws.send(JSON.stringify({ type: "shutdown", reason: "Server restarting.", reconnectMs: 3000 }));
          } catch {
            undefined;
          }
        }
        setTimeout(() => {
          for (const t of allLive()) {
            try {
              t.ws.close(1001, "shutdown");
            } catch {
              undefined;
            }
          }
          void store.close().finally(() => process.exit(0));
        }, cfg.shutdownDrainMs).unref?.();
      })();
    });
    // If nothing open, close() callback may never fire — exit path:
    setTimeout(() => {
      void store.close().finally(() => process.exit(0));
    }, cfg.shutdownDrainMs + 2000).unref?.();
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));

  return { port, close, store, cfg };
}

export async function main(): Promise<void> {
  await start();
}

// istanbul ignore if — normal binary entry:
if (require.main === module) {
  main().catch((e) => {
    logger.error("fatal", { err: String((e as Error).stack || e) });
    process.exit(1);
  });
}
