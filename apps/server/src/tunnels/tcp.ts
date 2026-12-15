/**
 * TCP tunnel control + public listener (node:net).
 * Allocates a port in [TCP_PORT_MIN, TCP_PORT_MAX] (or ephemeral when 0..0),
 * meters bytes into usage/quota, and cleans up sockets on close or expiry.
 */
import { createServer, type Server, type Socket } from "node:net";
import type WebSocket from "ws";
import { newId, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { logger } from "../logger";
import { audit } from "../auth/audit";
import { addUsage, snapshotFor, quotaBlockReason } from "../usage";
import { emitWebhook } from "../api/webhooks";
import { registerLive, unregisterLive, liveForUser, touchHeartbeat, type LiveTunnel } from "./registry";

interface TcpConn {
  connId: string;
  socket: Socket;
  opened: boolean;
  openTimer: NodeJS.Timeout;
  closed: boolean;
}

interface ActiveTcpServer {
  tunnelId: string;
  server: Server;
  port: number;
  conns: Map<string, TcpConn>;
}

const activeTcp = new Map<string, ActiveTcpServer>();
const usedPorts = new Set<number>();

function publicHostFromCfg(cfg: AppConfig): string {
  try {
    return new URL(cfg.publicBaseUrl).hostname;
  } catch {
    return cfg.publicDomain.split(":")[0] || "127.0.0.1";
  }
}

async function bindTcpPort(cfg: AppConfig, onConn: (sock: Socket) => void): Promise<{ server: Server; port: number }> {
  const tryListen = (p: number): Promise<{ server: Server; port: number }> =>
    new Promise((resolve, reject) => {
      const srv = createServer(onConn);
      const onErr = (e: Error) => {
        srv.removeAllListeners();
        try { srv.close(); } catch { undefined; }
        reject(e);
      };
      srv.once("error", onErr);
      srv.listen(p, cfg.host, () => {
        srv.off("error", onErr);
        const addr = srv.address();
        const actual = typeof addr === "object" && addr ? addr.port : p;
        resolve({ server: srv, port: actual });
      });
    });

  if (cfg.tcpPortMin === 0 && cfg.tcpPortMax === 0) {
    return tryListen(0);
  }
  const span = cfg.tcpPortMax - cfg.tcpPortMin + 1;
  const startOffset = Math.floor(Math.random() * span);
  for (let i = 0; i < span; i++) {
    const candidate = cfg.tcpPortMin + ((startOffset + i) % span);
    if (usedPorts.has(candidate)) continue;
    try {
      return await tryListen(candidate);
    } catch (e: unknown) {
      if ((e as NodeJS.ErrnoException).code === "EADDRINUSE") continue;
      throw e;
    }
  }
  throw Object.assign(new Error("No free TCP tunnel ports available."), { code: "TUNNEL_LIMIT_REACHED" });
}

function sendFrame(ws: WebSocket, frame: unknown): void {
  if (ws.readyState === 1) ws.send(JSON.stringify(frame));
}

export interface TcpRegisterContext {
  ws: WebSocket;
  store: Store;
  cfg: AppConfig;
  ip: string;
  userId: string | null;
  anonSessionId: string | null;
  currentTunnel: LiveTunnel | null;
  setTunnel: (t: LiveTunnel) => void;
}

export async function handleRegisterTcp(
  ctx: TcpRegisterContext,
  localPort: number,
  target: string | undefined,
): Promise<void> {
  const { ws, store, cfg, ip } = ctx;
  if (ctx.currentTunnel) {
    sendFrame(ws, { type: "error", code: "PROTOCOL_ERROR", message: "Already registered. Open a new connection for another tunnel.", fatal: false });
    return;
  }
  if (!cfg.tcpTunnelEnabled) {
    sendFrame(ws, { type: "error", code: "BAD_REQUEST", message: "TCP tunnels are disabled on this server.", fatal: true });
    ws.close(4400, "tcp-disabled");
    return;
  }

  const now = Date.now();
  let user = null as ReturnType<typeof store.db.users.find> | null;
  let expiresAt: number | null = null;
  let anonPathToken: string | null = null;
  let sess = null as ReturnType<typeof store.db.anonSessions.find> | null;

  if (ctx.userId) {
    user = store.db.users.find((u) => u.id === ctx.userId);
    if (!user || user.status !== "active") {
      sendFrame(ws, { type: "error", code: "ACCOUNT_SUSPENDED", message: "Account unavailable.", fatal: true });
      ws.close(4403, "account");
      return;
    }
    const limit = user.maxTunnels === 0 ? cfg.freeMaxConcurrentTunnels : user.maxTunnels;
    if (limit > 0 && liveForUser(user.id).length >= limit) {
      sendFrame(ws, { type: "error", code: "TUNNEL_LIMIT_REACHED", message: `Maximum of ${limit} active tunnels reached.`, fatal: false });
      audit(store, { actorId: user.id, actor: user.usernameLower, action: "tunnel.tcp.create", target: "limit", result: "denied:limit", ip });
      return;
    }
    const snap = snapshotFor(store, user, cfg, now);
    const blocked = quotaBlockReason(snap);
    if (blocked) {
      sendFrame(ws, {
        type: "error",
        code: blocked === "upload" ? "QUOTA_EXCEEDED_UPLOAD" : "QUOTA_EXCEEDED_DOWNLOAD",
        message: "Daily bandwidth quota exhausted. Try again after reset.",
        fatal: false,
      });
      return;
    }
  } else if (ctx.anonSessionId) {
    sess = store.db.anonSessions.find((s) => s.id === ctx.anonSessionId);
    if (!sess || sess.status !== "active" || sess.expiresAt <= now) {
      sendFrame(ws, { type: "error", code: "ANON_EXPIRED", message: "Anonymous session expired.", fatal: true });
      ws.close(4410, "anon-expired");
      return;
    }
    expiresAt = sess.expiresAt;
    anonPathToken = sess.pathToken;
  } else {
    sendFrame(ws, { type: "error", code: "PROTOCOL_ERROR", message: "Authenticate first.", fatal: true });
    ws.close(4401, "no-auth");
    return;
  }

  const tunnelId = newId("tun");
  const conns = new Map<string, TcpConn>();
  let liveTunnel!: LiveTunnel;

  const onSocket = (sock: Socket) => {
    if (!liveTunnel || ws.readyState !== 1) {
      sock.destroy();
      return;
    }
    if (liveTunnel.expiresAt !== null && liveTunnel.expiresAt <= Date.now()) {
      sock.destroy();
      unregisterLive(tunnelId);
      return;
    }
    if (user) {
      const blk = quotaBlockReason(snapshotFor(store, user, cfg));
      if (blk) {
        sock.destroy();
        return;
      }
    }
    if (conns.size >= cfg.tcpMaxConnections) {
      sock.destroy();
      return;
    }

    const connId = newId("tcpc");
    sock.pause();
    const openTimer = setTimeout(() => {
      const c = conns.get(connId);
      if (c && !c.opened) {
        closeConn(c, true);
      }
    }, 10_000);
    openTimer.unref?.();

    const conn: TcpConn = { connId, socket: sock, opened: false, openTimer, closed: false };
    conns.set(connId, conn);

    const closeConn = (c: TcpConn, notifyRemote: boolean) => {
      if (c.closed) return;
      c.closed = true;
      clearTimeout(c.openTimer);
      conns.delete(c.connId);
      try { c.socket.destroy(); } catch { undefined; }
      if (notifyRemote) sendFrame(ws, { type: "tcp_close", connId: c.connId });
    };

    sock.on("data", (buf: Buffer) => {
      if (conn.closed || ws.readyState !== 1) return;
      if (liveTunnel.expiresAt !== null && liveTunnel.expiresAt <= Date.now()) {
        closeConn(conn, true);
        unregisterLive(tunnelId);
        return;
      }
      if (user) {
        const blk = quotaBlockReason(snapshotFor(store, user, cfg));
        if (blk) {
          closeConn(conn, true);
          return;
        }
        addUsage(store, user.id, buf.length, 0);
      }
      liveTunnel.upBytes += buf.length;
      touchHeartbeat(liveTunnel);
      const CH = 48 * 1024;
      for (let off = 0; off < buf.length; off += CH) {
        const sl = buf.subarray(off, Math.min(off + CH, buf.length));
        sendFrame(ws, { type: "tcp_data", connId, data: sl.toString("base64") });
      }
    });
    sock.on("end", () => closeConn(conn, true));
    sock.on("close", () => closeConn(conn, true));
    sock.on("error", () => closeConn(conn, true));

    const remoteIp = (sock.remoteAddress || "unknown").replace(/^::ffff:/, "");
    sendFrame(ws, { type: "tcp_open", connId, remoteIp });
  };

  let bound: { server: Server; port: number };
  try {
    bound = await bindTcpPort(cfg, onSocket);
  } catch (e: unknown) {
    const code = (e as { code?: string }).code === "TUNNEL_LIMIT_REACHED" ? "TUNNEL_LIMIT_REACHED" : "INTERNAL_ERROR";
    sendFrame(ws, { type: "error", code, message: (e as Error).message, fatal: false });
    return;
  }

  usedPorts.add(bound.port);
  const routePath = `tcp:${bound.port}`;
  const publicHost = publicHostFromCfg(cfg);
  const publicUrl = `tcp://${publicHost}:${bound.port}`;

  const cleanup = () => {
    activeTcp.delete(tunnelId);
    usedPorts.delete(bound.port);
    for (const c of conns.values()) {
      c.closed = true;
      clearTimeout(c.openTimer);
      try { c.socket.destroy(); } catch { undefined; }
    }
    conns.clear();
    try { bound.server.close(); } catch { undefined; }
  };

  activeTcp.set(tunnelId, { tunnelId, server: bound.server, port: bound.port, conns });

  liveTunnel = {
    id: tunnelId,
    ws,
    userId: user ? user.id : null,
    usernameLower: user ? user.usernameLower : null,
    anonSessionId: sess ? sess.id : null,
    anonPathToken,
    routeId: null,
    routePath,
    slot: 0,
    label: target || `tcp://localhost:${localPort}`,
    connectedAt: now,
    lastHeartbeat: now,
    expiresAt,
    pending: new Map(),
    inFlight: 0,
    upBytes: 0,
    downBytes: 0,
    onClose: cleanup,
  };

  registerLive(liveTunnel);
  ctx.setTunnel(liveTunnel);

  await store.tx(() => {
    if (sess) sess.tunnelId = tunnelId;
    store.db.tunnels.push({
      id: tunnelId,
      userId: user ? user.id : null,
      routeId: null,
      routePath,
      slot: 0,
      label: liveTunnel.label,
      status: "connected",
      anon: !!sess,
      anonSessionId: sess ? sess.id : null,
      connectedAt: now,
      lastSeenAt: now,
      closedAt: null,
      upBytes: 0,
      downBytes: 0,
    });
  });

  if (user) {
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "tunnel.tcp.create", target: `${tunnelId}:${bound.port}`, result: "ok", ip });
    emitWebhook(store, user.id, "tunnel.online", { tunnelId, routePath, publicUrl, slot: 0 });
  }
  const resume = (ws as unknown as { __anonResume?: string }).__anonResume;
  sendFrame(ws, {
    type: "registered_tcp",
    tunnelId,
    publicPort: bound.port,
    publicHost,
    publicUrl,
    anonymous: !!sess,
    expiresAt,
    ...(sess && resume ? { resumeToken: resume } : {}),
  });
  logger.info("tcp tunnel registered", { tunnelId, publicPort: bound.port });
}

export function handleTcpReply(
  t: LiveTunnel,
  store: Store,
  cfg: AppConfig,
  frame: { type: "tcp_opened" | "tcp_data" | "tcp_close"; connId: string; data?: string; error?: string },
): void {
  const entry = activeTcp.get(t.id);
  if (!entry) return;
  const conn = entry.conns.get(frame.connId);
  if (!conn || conn.closed) return;
  touchHeartbeat(t);

  if (frame.type === "tcp_opened") {
    clearTimeout(conn.openTimer);
    conn.opened = true;
    conn.socket.resume();
    return;
  }
  if (frame.type === "tcp_data" && typeof frame.data === "string") {
    let buf: Buffer;
    try {
      buf = Buffer.from(frame.data, "base64");
      if (buf.length > 64 * 1024) return;
    } catch {
      return;
    }
    if (t.userId) {
      const user = store.db.users.find((u) => u.id === t.userId);
      if (user) {
        const blk = quotaBlockReason(snapshotFor(store, user, cfg));
        if (blk) {
          conn.closed = true;
          entry.conns.delete(conn.connId);
          try { conn.socket.destroy(); } catch { undefined; }
          sendFrame(t.ws, { type: "tcp_close", connId: conn.connId });
          return;
        }
        addUsage(store, user.id, 0, buf.length);
      }
    }
    t.downBytes += buf.length;
    try {
      conn.socket.write(buf);
    } catch {
      conn.closed = true;
      entry.conns.delete(conn.connId);
    }
    return;
  }
  if (frame.type === "tcp_close") {
    conn.closed = true;
    clearTimeout(conn.openTimer);
    entry.conns.delete(conn.connId);
    try {
      if (frame.error) conn.socket.destroy();
      else conn.socket.end();
    } catch {
      undefined;
    }
  }
}

export function closeAllTcpTunnels(): void {
  for (const id of [...activeTcp.keys()]) {
    unregisterLive(id);
  }
}
