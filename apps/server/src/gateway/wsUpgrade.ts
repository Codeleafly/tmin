/**
 * Public WebSocket Upgrade & Bidirectional Tunnel Bridge.
 * Extracted from router.ts to keep modules crisp and <= 700 lines.
 */
import type { IncomingMessage } from "node:http";
import type { Socket } from "node:net";
import type WebSocket from "ws";
import { parsePublicPath, resolveUserRoute, newRequestId, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { clientIp } from "../http";
import { liveByRoute, type LiveTunnel, type PendingRequest } from "../tunnels/registry";
import { snapshotFor, quotaBlockReason, addUsage } from "../usage";
import { enforceRoutePolicy } from "./policy";
import { checkRouteRateLimit } from "./routeControls";
import { isMethodAllowed, isUserAgentBlocked, isCountryAllowed, checkCircuit } from "./resilience";

const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
]);

function cleanHeaders(raw: IncomingMessage["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (HOP_BY_HOP.has(k.toLowerCase())) continue;
    if (typeof v === "string") out[k] = v.slice(0, 8192);
    else if (Array.isArray(v)) out[k] = v.join(", ").slice(0, 8192);
  }
  return out;
}

export interface WsGatewayDeps {
  store: Store;
  cfg: AppConfig;
}

/** Bridge a public WebSocket client to the tunnel holding the route. */
export function handlePublicUpgrade(req: IncomingMessage, socket: Socket, head: Buffer, deps: WsGatewayDeps, wss: WebSocket.Server): void {
  const { store, cfg } = deps;
  const rawUrl = req.url || "/";
  const pathname = rawUrl.split("?")[0];
  let parsed: ReturnType<typeof parsePublicPath> = null;
  try {
    parsed = parsePublicPath(decodeURI(pathname));
  } catch {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    socket.destroy();
    return;
  }
  if (store.db.settings.maintenanceMode) {
    socket.write("HTTP/1.1 503 Service Unavailable\r\n\r\n");
    socket.destroy();
    return;
  }
  if (!parsed) {
    socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
    socket.destroy();
    return;
  }
  let routePath: string;
  let tunnel: LiveTunnel | undefined;
  let userId: string | null = null;
  if (parsed.username.startsWith("a-")) {
    const sess = store.db.anonSessions.find((s) => s.pathToken === parsed!.username);
    if (!sess) {
      socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
      socket.destroy();
      return;
    }
    if (sess.status !== "active" || sess.expiresAt <= Date.now()) {
      socket.write("HTTP/1.1 410 Gone\r\n\r\n");
      socket.destroy();
      return;
    }
    routePath = `/${sess.pathToken}`;
    tunnel = liveByRoute(routePath);
  } else {
    const userRoutes = store.db.routes.filter((r) => r.usernameLower === parsed!.username);
    const resolved = resolveUserRoute(decodeURI(pathname), userRoutes);
    const route = resolved?.route;
    if (!route || !resolved) {
      socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
      socket.destroy();
      return;
    }
    parsed = { username: parsed.username, slot: resolved.slot, rest: resolved.rest };
    const owner = store.db.users.find((u) => u.id === route.userId);
    if (!owner || owner.status !== "active") {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
    if (route.paused || !checkCircuit(route).allowed) {
      socket.write("HTTP/1.1 503 Service Unavailable\r\n\r\n");
      socket.destroy();
      return;
    }
    if (!isMethodAllowed(route, "GET")) {
      socket.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n");
      socket.destroy();
      return;
    }
    if (isUserAgentBlocked(route, req.headers["user-agent"]) || !isCountryAllowed(route, req.headers["cf-ipcountry"], req.headers["x-vercel-ip-country"])) {
      socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      socket.destroy();
      return;
    }
    const pubIp = clientIp(req, cfg.trustProxy);
    if (checkRouteRateLimit(route, pubIp) > 0) {
      socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
      socket.destroy();
      return;
    }
    const snap = snapshotFor(store, owner, cfg);
    if (quotaBlockReason(snap)) {
      socket.write("HTTP/1.1 429 Too Many Requests\r\n\r\n");
      socket.destroy();
      return;
    }
    const pol = enforceRoutePolicy(req, null, route, pubIp, newRequestId());
    if (!pol.allowed) {
      socket.write(`HTTP/1.1 ${pol.status === 429 ? "429 Too Many Requests" : pol.status === 401 ? "401 Unauthorized" : "403 Forbidden"}\r\n\r\n`);
      socket.destroy();
      return;
    }
    routePath = route.slot === 1 ? `/${parsed.username}` : `/${parsed.username}/${route.slot}`;
    tunnel = liveByRoute(routePath);
    userId = owner.id;
  }
  if (!tunnel || tunnel.ws.readyState !== 1) {
    socket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    socket.destroy();
    return;
  }
  if (tunnel.expiresAt !== null && tunnel.expiresAt <= Date.now()) {
    socket.write("HTTP/1.1 410 Gone\r\n\r\n");
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (publicWs) => {
    bridgeWs(publicWs, tunnel!, parsed!, req, deps, userId);
  });
}

function bridgeWs(
  publicWs: WebSocket,
  tunnel: LiveTunnel,
  parsed: { username: string; slot: number; rest: string },
  req: IncomingMessage,
  deps: WsGatewayDeps,
  userId: string | null,
): void {
  const { cfg } = deps;
  const requestId = newRequestId();
  const started = Date.now();
  const fwdPath = (parsed.rest || "/") + ((req.url || "").includes("?") ? "?" + (req.url || "").split("?").slice(1).join("?") : "");
  const headers = cleanHeaders(req.headers);
  const inboundProto = req.headers["x-forwarded-proto"];
  headers["x-forwarded-for"] = clientIp(req, cfg.trustProxy);
  headers["x-forwarded-proto"] = cfg.trustProxy && typeof inboundProto === "string" && inboundProto.length > 0
    ? inboundProto.split(",")[0].trim()
    : "http";
  const deadline = started + cfg.wsMaxLifetimeSeconds * 1000;
  let closed = false;
  let upBytes = 0;
  let downBytes = 0;

  const pending: PendingRequest = {
    requestId,
    method: "GET",
    path: fwdPath,
    headers,
    body: [],
    bodyBytes: 0,
    resolve: () => undefined,
    reject: () => cleanup(1011, "tunnel error"),
    timer: setTimeout(() => cleanup(4408, "ws accept timeout"), cfg.requestTimeoutMs),
    wsUpgrade: true,
    wsSocket: publicWs,
    startedAt: started,
    userId,
    anonSessionId: tunnel.anonSessionId,
    routeId: tunnel.routeId ?? tunnel.anonSessionId ?? "unknown",
  };
  pending.timer.unref?.();
  tunnel.pending.set(requestId, pending);
  tunnel.inFlight += 1;
  tunnel.ws.send(JSON.stringify({ type: "request_head", requestId, method: "GET", path: fwdPath, headers, wsUpgrade: true }));

  const lifetime = setTimeout(() => cleanup(1000, "ws lifetime exceeded"), cfg.wsMaxLifetimeSeconds * 1000);
  lifetime.unref?.();

  publicWs.on("message", (data, isBinary) => {
    if (closed) return;
    if (Date.now() > deadline) {
      cleanup(1000, "lifetime");
      return;
    }
    const buf = Buffer.isBuffer(data) ? data : Buffer.from(data as ArrayBuffer);
    if (buf.length > cfg.wsMaxFrameBytes) {
      cleanup(1009, "frame too large");
      return;
    }
    upBytes += buf.length;
    tunnel.upBytes += buf.length;
    if (userId) addUsage(deps.store, userId, buf.length, 0);
    tunnel.ws.send(JSON.stringify({ type: "ws_frame", requestId, data: buf.toString("base64"), binary: !!isBinary }));
  });
  publicWs.on("close", () => {
    cleanup(-1, "public closed");
  });
  publicWs.on("error", () => cleanup(-1, "public error"));

  function cleanup(code: number, _reason: string): void {
    if (closed) return;
    closed = true;
    clearTimeout(lifetime);
    clearTimeout(pending.timer);
    tunnel.pending.delete(requestId);
    tunnel.inFlight = Math.max(0, tunnel.inFlight - 1);
    if (userId) {
      deps.store.markDirty();
    }
    tunnel.downBytes += downBytes;
    try {
      if (tunnel.ws.readyState === 1) tunnel.ws.send(JSON.stringify({ type: "ws_close", requestId, code: code > 0 ? code : 1000 }));
    } catch {
      undefined;
    }
    try {
      if (code > 0 && publicWs.readyState === 1) publicWs.close(code);
    } catch {
      undefined;
    }
  }

  (pending as unknown as { __countDown?: (n: number) => void }).__countDown = (n: number) => {
    downBytes += n;
  };
}
