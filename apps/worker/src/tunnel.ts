/**
 * Cloudflare Durable Object tunnel control plane (/tunnel) + public HTTP/WS gateway.
 */
import { PROTOCOL_VERSION } from "../../../packages/protocol/src/index";
import { validateClientFrame, asClientFrame } from "../../../packages/protocol/src/validate";
import { parsePublicPath, resolveUserRoute } from "../../../packages/shared/src/routes";
import { isBrowserNavigation, rewriteTunnelLocation, publicRoutePrefixFor, buildTunnelCtxCookie } from "../../../packages/shared/src/tunnelContext";
import type { CfWebSocket, CfWebSocketPair, WorkerConfig } from "./cf-types";
import type { WorkerStore, RouteRow } from "./db";
import { sha256Hex, anonPathToken, ipHash, newBearerToken, newId, newRequestId, bytesToBase64, base64ToBytes } from "./crypto";
import { errRes, clientIp, audit, addUsage, snapshotFor, quotaBlockReason } from "./helpers";
import { enforceRoutePolicy, captureInspectorEntry, emitWebhook } from "./policy";
import { checkRouteRateLimit, buildCorsHeaders, applyRewritePrefix, stripHeadersRecord, recordRouteStats } from "./route-controls";
import {
  checkCircuit, recordCircuitSuccess, recordCircuitFailure,
  canCacheRequest, getCachedResponse, setCachedResponse,
  isMethodAllowed, isUserAgentBlocked, isCountryAllowed, transformQueryString, pushWorkerNotification,
} from "./resilience";

declare const WebSocketPair: { new (): CfWebSocketPair };

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const HOP_BY_HOP = new Set([
  "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
  "te", "trailer", "transfer-encoding", "upgrade", "proxy-connection",
]);

interface PendingHttp {
  requestId: string;
  resolve: (r: { status: number; headers: Record<string, string>; setCookies?: string[]; body: Uint8Array }) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
  head?: { status: number; headers: Record<string, string>; setCookies?: string[] };
  chunks: Uint8Array[];
  totalBytes: number;
  wsSocket?: CfWebSocket;
  userId: string | null;
  downBytes: number;
}

export interface LiveTunnel {
  id: string;
  ws: CfWebSocket;
  userId: string | null;
  usernameLower: string | null;
  anonSessionId: string | null;
  routeId: string | null;
  routePath: string;
  slot: number;
  label: string;
  connectedAt: number;
  lastHeartbeat: number;
  expiresAt: number | null;
  pending: Map<string, PendingHttp>;
  inFlight: number;
  upBytes: number;
  downBytes: number;
}

export class TunnelHubRuntime {
  private byId = new Map<string, LiveTunnel>();
  private byRoute = new Map<string, LiveTunnel>();
  private anonBlocks = new Map<string, number>();

  constructor(
    private store: WorkerStore,
    private getCfg: () => WorkerConfig,
    private renderOfflinePage: (routePath: string, requestId: string, offlineTitle?: string) => Promise<Response>,
    private waitUntil: (p: Promise<unknown>) => void,
    private emitEvent: (event: string, data: Record<string, unknown>, targetUserId?: string | null) => void = () => undefined,
  ) {}
  private quotaWarnedDay = new Map<string, string>();

  liveCount(): number { return this.byId.size; }
  liveIds(): Set<string> { return new Set(this.byId.keys()); }
  liveById(id: string): LiveTunnel | undefined { return this.byId.get(id); }
  liveByRoute(routePath: string): LiveTunnel | undefined { return this.byRoute.get(routePath); }
  liveForUser(userId: string): LiveTunnel[] { return [...this.byId.values()].filter((t) => t.userId === userId); }

  allLiveAdmin() {
    const cfg = this.getCfg();
    return [...this.byId.values()].map((t) => ({
      id: t.id, routePath: t.routePath, publicUrl: cfg.publicBaseUrl + t.routePath, slot: t.slot, label: t.label,
      status: "online", anonymous: !!t.anonSessionId, owner: t.usernameLower ?? "anonymous", userId: t.userId,
      connectedAt: t.connectedAt, lastHeartbeat: t.lastHeartbeat, expiresAt: t.expiresAt, inFlight: t.inFlight, upBytes: t.upBytes, downBytes: t.downBytes,
    }));
  }

  anonListAdmin() {
    const cfg = this.getCfg();
    const now = Date.now();
    return [...this.store.db.anonSessions].sort((a, b) => b.createdAt - a.createdAt).slice(0, 100).map((s) => ({
      id: s.id, path: `/${s.pathToken}`, publicUrl: `${cfg.publicBaseUrl}/${s.pathToken}`, status: s.status,
      createdAt: s.createdAt, expiresAt: s.expiresAt, secondsLeft: Math.max(0, Math.floor((s.expiresAt - now) / 1000)),
      tunnelId: s.tunnelId, live: s.tunnelId ? this.byId.has(s.tunnelId) : false,
    }));
  }

  metricsAdmin() {
    const logs = this.store.db.requestLogs.slice(-500);
    const avgMs = logs.length ? Math.round(logs.reduce((n, l) => n + l.ms, 0) / logs.length) : 0;
    const errRate = logs.length ? logs.filter((l) => l.status >= 500).length / logs.length : 0;
    let up = 0, down = 0;
    for (const t of this.byId.values()) { up += t.upBytes; down += t.downBytes; }
    return {
      liveTunnels: this.byId.size, users: this.store.db.users.length,
      pendingUsers: this.store.db.users.filter((u) => u.status === "pending").length,
      activeAnon: this.store.db.anonSessions.filter((s) => s.status === "active").length,
      avgLatencyMs: avgMs, errorRate: Number(errRate.toFixed(4)), liveUpBytes: up, liveDownBytes: down,
      uptimeSeconds: 0, memory: { rss: 0 },
    };
  }

  tunnelListFor(userId: string) {
    const cfg = this.getCfg();
    const now = Date.now();
    return this.store.db.tunnels.filter((t) => t.userId === userId).sort((a, b) => b.connectedAt - a.connectedAt).slice(0, 50).map((m) => {
      const live = this.byId.get(m.id);
      return {
        id: m.id, routePath: m.routePath, publicUrl: cfg.publicBaseUrl + m.routePath, slot: m.slot, label: m.label,
        status: live ? "online" : m.status === "connected" ? "stale" : "offline", anonymous: m.anon,
        connectedAt: m.connectedAt, lastSeenAt: live ? live.lastHeartbeat : m.lastSeenAt,
        uptimeSeconds: live ? Math.floor((now - live.connectedAt) / 1000) : null,
        upBytes: live ? live.upBytes : m.upBytes, downBytes: live ? live.downBytes : m.downBytes, expiresAt: live ? live.expiresAt : null,
      };
    });
  }

  terminateTunnel(id: string, reason: string): boolean {
    const live = this.byId.get(id);
    const meta = this.store.db.tunnels.find((t) => t.id === id);
    if (!live && !meta) return false;
    if (live) {
      try { live.ws.send(JSON.stringify({ type: "shutdown", reason, reconnectMs: 0 })); live.ws.close(1000, "terminated"); } catch { undefined; }
      this.unregisterLive(live.id);
    }
    if (meta) { meta.status = "closed"; meta.closedAt = Date.now(); }
    return true;
  }

  private unregisterLive(id: string): void {
    const t = this.byId.get(id);
    if (!t) return;
    this.byId.delete(id);
    if (this.byRoute.get(t.routePath) === t) this.byRoute.delete(t.routePath);
    for (const p of t.pending.values()) {
      clearTimeout(p.timer);
      if (p.wsSocket) { try { p.wsSocket.close(1011, "tunnel disconnected"); } catch { undefined; } }
      p.reject(Object.assign(new Error("Tunnel disconnected"), { code: "UPSTREAM_UNAVAILABLE" }));
    }
    t.pending.clear();
  }

  sweep(): void {
    const cfg = this.getCfg();
    const now = Date.now();
    let dirty = false;
    for (const t of [...this.byId.values()]) {
      if (t.ws.readyState !== 1 || now - t.lastHeartbeat > cfg.heartbeatTimeoutMs) {
        this.terminateTunnel(t.id, "Heartbeat timeout.");
        dirty = true;
      }
    }
    for (const s of this.store.db.anonSessions) {
      if (s.status === "active" && s.expiresAt <= now) {
        s.status = "expired";
        dirty = true;
        if (s.tunnelId && this.byId.has(s.tunnelId)) this.terminateTunnel(s.tunnelId, "Anonymous session expired.");
        audit(this.store, { actor: "system", action: "anon.expire", target: s.id, result: "ok", ip: "-" });
      }
    }
    if (this.store.pruneRetention(now, this.liveIds())) dirty = true;
    if (dirty) this.store.flush();
  }

  handleTunnelUpgrade(req: Request): Response {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();
    const ip = clientIp(req);
    const state: { authed: boolean; userId: string | null; anonSessionId: string | null; tunnel: LiveTunnel | null; anonResume?: string } = {
      authed: false, userId: null, anonSessionId: null, tunnel: null,
    };
    const send = (o: unknown) => {
      try {
        if (server.readyState === 1) server.send(JSON.stringify(o));
      } catch {
        undefined;
      }
    };

    const helloTimer = setTimeout(() => {
      if (!state.authed) { send({ type: "error", code: "PROTOCOL_ERROR", message: "Expected hello first.", fatal: true }); try { server.close(4401, "hello-timeout"); } catch { undefined; } }
    }, 10_000);

    const hbTimer = setInterval(() => {
      if (server.readyState !== 1) {
        clearInterval(hbTimer);
        return;
      }
      send({ type: "heartbeat", at: Date.now() });
      const t = state.tunnel;
      if (t && Date.now() - t.lastHeartbeat > this.getCfg().heartbeatTimeoutMs) {
        send({ type: "shutdown", reason: "Heartbeat timeout.", reconnectMs: 2000 });
        try { server.close(4408, "heartbeat-timeout"); } catch { undefined; }
        this.unregisterLive(t.id);
      }
    }, this.getCfg().heartbeatIntervalMs);

    const cleanupTunnelSocket = () => {
      clearTimeout(helloTimer);
      clearInterval(hbTimer);
      if (state.tunnel) {
        const t = state.tunnel;
        state.tunnel = null;
        this.unregisterLive(t.id);
        const m = this.store.db.tunnels.find((x) => x.id === t.id);
        if (m && m.status === "connected") { m.status = "closed"; m.closedAt = Date.now(); m.upBytes = t.upBytes; m.downBytes = t.downBytes; this.store.flush(); }
        if (t.userId) {
          emitWebhook(this.store, t.userId, "tunnel.offline", { tunnelId: t.id, routePath: t.routePath }, this.waitUntil);
          this.emitEvent("tunnel.offline", { tunnelId: t.id, routePath: t.routePath }, t.userId);
        }
      }
    };

    server.addEventListener("close", cleanupTunnelSocket);
    server.addEventListener("error", cleanupTunnelSocket);

    server.addEventListener("message", (ev) => {
      void (async () => {
        let parsed: unknown;
        try { parsed = JSON.parse(String(ev.data)); } catch { send({ type: "error", code: "PROTOCOL_ERROR", message: "Frame must be JSON.", fatal: false }); return; }
        const inv = validateClientFrame(parsed);
        if (inv) { send({ type: "error", code: "PROTOCOL_ERROR", message: inv, fatal: false }); return; }
        const frame = asClientFrame(parsed);
        const cfg = this.getCfg();
        if (!state.authed) {
          if (frame.type !== "hello") { send({ type: "error", code: "PROTOCOL_ERROR", message: "First frame must be hello.", fatal: true }); server.close(4401, "hello-required"); return; }
          if (frame.protocolVersion !== PROTOCOL_VERSION) { send({ type: "error", code: "PROTOCOL_VERSION_MISMATCH", message: `Server speaks protocol ${PROTOCOL_VERSION}.`, fatal: true }); server.close(4406, "version"); return; }
          if (frame.auth.mode === "token") {
            const h = await sha256Hex(frame.auth.token);
            const tok = this.store.db.tokens.find((t) => t.tokenHash === h);
            if (!tok || tok.revokedAt !== null || (tok.expiresAt !== null && tok.expiresAt <= Date.now())) {
              send({ type: "error", code: "TOKEN_REVOKED", message: "Token invalid, expired or revoked.", fatal: true }); server.close(4401, "bad-token"); return;
            }
            const scopes = Array.isArray(tok.scopes) && tok.scopes.length > 0 ? tok.scopes : ["tunnel", "api"];
            if (!scopes.includes("tunnel")) {
              send({ type: "error", code: "FORBIDDEN", message: "Token missing required \"tunnel\" scope.", fatal: true }); server.close(4403, "missing-scope"); return;
            }
            const user = this.store.db.users.find((u) => u.id === tok.userId);
            if (!user || user.status !== "active") {
              send({ type: "error", code: user?.status === "pending" ? "ACCOUNT_PENDING" : "ACCOUNT_SUSPENDED", message: user?.status === "pending" ? "Account pending admin approval." : "Account unavailable.", fatal: true });
              server.close(4403, "account"); return;
            }
            tok.lastUsedAt = Date.now(); this.store.flush();
            state.authed = true; state.userId = user.id; clearTimeout(helloTimer);
            send({ type: "welcome", protocolVersion: PROTOCOL_VERSION, tunnelId: "pending", routePath: "", publicUrl: "", anonymous: false, expiresAt: null });
          } else {
            const now = Date.now();
            const iph = await ipHash(ip, cfg.sessionSecret);
            const blockedUntil = this.anonBlocks.get(iph) ?? 0;
            if (blockedUntil > now) { send({ type: "error", code: "ANON_LIMIT_REACHED", message: "Too many anonymous sessions from this address. Try again later.", fatal: true }); server.close(4429, "anon-limit"); return; }
            if (blockedUntil > 0) this.anonBlocks.delete(iph);
            const resume = (frame.auth as { resumeToken?: string }).resumeToken;
            if (typeof resume === "string" && resume.length > 0) {
              const rHash = await sha256Hex(resume);
              const sess = this.store.db.anonSessions.find((s) => s.resumeHash === rHash && s.status === "active" && s.expiresAt > now);
              if (sess) {
                state.authed = true; state.anonSessionId = sess.id; clearTimeout(helloTimer);
                send({ type: "welcome", protocolVersion: PROTOCOL_VERSION, tunnelId: "pending", routePath: `/${sess.pathToken}`, publicUrl: `${cfg.publicBaseUrl}/${sess.pathToken}`, anonymous: true, expiresAt: sess.expiresAt });
                return;
              }
            }
            const activeIp = this.store.db.anonSessions.filter((s) => s.status === "active" && s.expiresAt > now && s.ipHash === iph).length;
            if (activeIp >= cfg.anonymousMaxPerIp) {
              if (cfg.anonymousAbuseBlockSeconds > 0) this.anonBlocks.set(iph, now + cfg.anonymousAbuseBlockSeconds * 1000);
              send({ type: "error", code: "ANON_LIMIT_REACHED", message: `Anonymous limit (${cfg.anonymousMaxPerIp}/IP) reached.`, fatal: true }); server.close(4429, "anon-limit"); return;
            }
            const resTok = await newBearerToken();
            const sess = { id: newId("anon"), pathToken: anonPathToken(), tunnelId: null as string | null, ipHash: iph, resumeHash: resTok.hash, createdAt: now, expiresAt: now + cfg.anonymousTtlSeconds * 1000, status: "active" as const };
            this.store.db.anonSessions.push(sess); this.store.flush();
            state.authed = true; state.anonSessionId = sess.id; state.anonResume = resTok.secret; clearTimeout(helloTimer);
            send({ type: "welcome", protocolVersion: PROTOCOL_VERSION, tunnelId: "pending", routePath: `/${sess.pathToken}`, publicUrl: `${cfg.publicBaseUrl}/${sess.pathToken}`, anonymous: true, expiresAt: sess.expiresAt });
          }
          return;
        }
        if (frame.type === "register_tcp") {
          send({ type: "error", code: "BAD_REQUEST", message: "TCP tunnels are only supported on the self-hosted Node server.", fatal: true });
          server.close(4400, "tcp-unsupported");
          return;
        }
        if (frame.type === "register") {
          if (state.tunnel) { send({ type: "error", code: "PROTOCOL_ERROR", message: "Already registered.", fatal: false }); return; }
          const now = Date.now();
          if (state.userId) {
            const user = this.store.db.users.find((u) => u.id === state.userId);
            if (!user || user.status !== "active") { send({ type: "error", code: "ACCOUNT_SUSPENDED", message: "Account unavailable.", fatal: true }); server.close(4403, "account"); return; }
            const lim = user.maxTunnels === 0 ? cfg.freeMaxConcurrentTunnels : user.maxTunnels;
            if (lim > 0 && this.liveForUser(user.id).length >= lim) {
              send({ type: "error", code: "TUNNEL_LIMIT_REACHED", message: `Max ${lim} concurrent tunnels allowed.`, fatal: false }); return;
            }
            const blk = quotaBlockReason(snapshotFor(this.store, user, cfg, now));
            if (blk) { send({ type: "error", code: blk === "upload" ? "QUOTA_EXCEEDED_UPLOAD" : "QUOTA_EXCEEDED_DOWNLOAD", message: "Daily bandwidth quota exhausted.", fatal: false }); return; }
            let route = this.store.db.routes.find((r) => r.userId === user.id && r.slot === frame.slot);
            if (!route) { route = { id: newId("rte"), userId: user.id, usernameLower: user.usernameLower, slot: frame.slot, createdAt: now }; this.store.db.routes.push(route); }
            const routePath = frame.slot === 1 ? `/${user.usernameLower}` : `/${user.usernameLower}/${frame.slot}`;
            const tunnelId = newId("tun");
            const t: LiveTunnel = { id: tunnelId, ws: server, userId: user.id, usernameLower: user.usernameLower, anonSessionId: null, routeId: route.id, routePath, slot: frame.slot, label: frame.target || `localhost:${frame.localPort}`, connectedAt: now, lastHeartbeat: now, expiresAt: null, pending: new Map(), inFlight: 0, upBytes: 0, downBytes: 0 };
            this.byId.set(t.id, t); this.byRoute.set(t.routePath, t); state.tunnel = t;
            this.store.db.tunnels.push({ id: tunnelId, userId: user.id, routeId: route.id, routePath, slot: frame.slot, label: t.label, status: "connected", anon: false, anonSessionId: null, connectedAt: now, lastSeenAt: now, closedAt: null, upBytes: 0, downBytes: 0 });
            audit(this.store, { actorId: user.id, actor: user.usernameLower, action: "tunnel.create", target: tunnelId, result: "ok", ip });
            this.store.flush();
            emitWebhook(this.store, user.id, "tunnel.online", { tunnelId, routePath, publicUrl: cfg.publicBaseUrl + routePath, slot: frame.slot }, this.waitUntil);
            this.emitEvent("tunnel.online", { tunnelId, routePath, publicUrl: cfg.publicBaseUrl + routePath, slot: frame.slot }, user.id);
            send({ type: "registered", tunnelId, routePath, publicUrl: cfg.publicBaseUrl + routePath, ...(route.slug ? { aliasUrl: `${cfg.publicBaseUrl}/${user.usernameLower}/${route.slug}` } : {}), slot: frame.slot, anonymous: false, expiresAt: null });
          } else if (state.anonSessionId) {
            if (frame.slot !== 1) { send({ type: "error", code: "BAD_REQUEST", message: "Anonymous tunnels only support slot 1.", fatal: false }); return; }
            const sess = this.store.db.anonSessions.find((s) => s.id === state.anonSessionId);
            if (!sess || sess.status !== "active" || sess.expiresAt <= now) { send({ type: "error", code: "ANON_EXPIRED", message: "Anonymous session expired.", fatal: true }); server.close(4410, "anon-expired"); return; }
            const routePath = `/${sess.pathToken}`;
            const tunnelId = newId("tun");
            const t: LiveTunnel = { id: tunnelId, ws: server, userId: null, usernameLower: null, anonSessionId: sess.id, routeId: null, routePath, slot: 1, label: frame.target || `localhost:${frame.localPort}`, connectedAt: now, lastHeartbeat: now, expiresAt: sess.expiresAt, pending: new Map(), inFlight: 0, upBytes: 0, downBytes: 0 };
            this.byId.set(t.id, t); this.byRoute.set(t.routePath, t); state.tunnel = t;
            sess.tunnelId = tunnelId;
            this.store.db.tunnels.push({ id: tunnelId, userId: null, routeId: null, routePath, slot: 1, label: t.label, status: "connected", anon: true, anonSessionId: sess.id, connectedAt: now, lastSeenAt: now, closedAt: null, upBytes: 0, downBytes: 0 });
            this.store.flush();
            send({ type: "registered", tunnelId, routePath, publicUrl: cfg.publicBaseUrl + routePath, slot: 1, anonymous: true, expiresAt: sess.expiresAt, ...(state.anonResume ? { resumeToken: state.anonResume } : {}) });
          }
          return;
        }
        if (frame.type === "heartbeat") {
          if (state.tunnel) state.tunnel.lastHeartbeat = Date.now();
          send({ type: "heartbeat_ack", at: Date.now() });
          return;
        }
        if (frame.type === "bye") { server.close(1000, "bye"); return; }
        const t = state.tunnel;
        if (!t) return;
        if (frame.type === "response_head" || frame.type === "response_chunk" || frame.type === "response_end" || frame.type === "response_error") {
          const p = t.pending.get(frame.requestId);
          if (!p) return;
          t.lastHeartbeat = Date.now();
          if (frame.type === "response_head") { p.head = { status: frame.status, headers: frame.headers, setCookies: frame.setCookies }; return; }
          if (frame.type === "response_chunk") {
            const bytes = base64ToBytes(frame.data);
            p.totalBytes += bytes.byteLength;
            if (p.totalBytes > cfg.maxBodyBytes) {
              clearTimeout(p.timer); t.pending.delete(p.requestId); t.inFlight = Math.max(0, t.inFlight - 1);
              p.reject(Object.assign(new Error("Response too large."), { code: "PAYLOAD_TOO_LARGE" })); return;
            }
            p.chunks.push(bytes); t.downBytes += bytes.byteLength; return;
          }
          if (frame.type === "response_end") {
            clearTimeout(p.timer); t.pending.delete(p.requestId); t.inFlight = Math.max(0, t.inFlight - 1);
            const total = p.chunks.reduce((n, c) => n + c.byteLength, 0);
            const body = new Uint8Array(total);
            let off = 0; for (const c of p.chunks) { body.set(c, off); off += c.byteLength; }
            p.resolve({ status: p.head?.status ?? 200, headers: p.head?.headers ?? {}, setCookies: p.head?.setCookies, body });
            return;
          }
          clearTimeout(p.timer); t.pending.delete(p.requestId); t.inFlight = Math.max(0, t.inFlight - 1);
          p.reject(Object.assign(new Error(frame.message || "Upstream error"), { code: "UPSTREAM_UNAVAILABLE" }));
          return;
        }
        if (frame.type === "ws_frame" || frame.type === "ws_closed" || frame.type === "ws_opened") {
          const p = t.pending.get(frame.requestId);
          if (!p || !p.wsSocket || p.wsSocket.readyState !== 1) return;
          if (frame.type === "ws_frame") {
            const bytes = base64ToBytes(frame.data);
            t.downBytes += bytes.byteLength; p.downBytes += bytes.byteLength;
            if (p.userId) addUsage(this.store, p.userId, 0, bytes.byteLength);
            p.wsSocket.send(frame.binary ? bytes : new TextDecoder().decode(bytes));
          } else if (frame.type === "ws_closed") {
            try { p.wsSocket.close(frame.code || 1000); } catch { undefined; }
          }
        }
      })();
    });

    return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
  }

  async dispatchToTunnel(
    t: LiveTunnel,
    head: { requestId: string; method: string; path: string; headers: Record<string, string>; wsUpgrade: boolean },
    body: Uint8Array,
    opts?: { timeoutMs?: number; maxBodyBytes?: number },
  ): Promise<{ status: number; headers: Record<string, string>; setCookies?: string[]; body: Uint8Array }> {
    const cfg = this.getCfg();
    const effectiveMaxBody = opts?.maxBodyBytes && opts.maxBodyBytes > 0 ? Math.min(opts.maxBodyBytes, cfg.maxBodyBytes) : cfg.maxBodyBytes;
    const effectiveTimeout = opts?.timeoutMs && opts.timeoutMs > 0 ? Math.min(opts.timeoutMs, cfg.requestTimeoutMs) : cfg.requestTimeoutMs;
    if (t.ws.readyState !== 1) throw Object.assign(new Error("Tunnel unavailable"), { code: "UPSTREAM_UNAVAILABLE" });
    if (t.expiresAt !== null && t.expiresAt <= Date.now()) throw Object.assign(new Error("Anonymous session expired."), { code: "ANON_EXPIRED" });
    if (t.inFlight >= cfg.maxConcurrentPerTunnel) throw Object.assign(new Error("Tunnel busy."), { code: "RATE_LIMITED" });
    if (body.byteLength > effectiveMaxBody) throw Object.assign(new Error("Body too large."), { code: "PAYLOAD_TOO_LARGE" });

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        t.pending.delete(head.requestId); t.inFlight = Math.max(0, t.inFlight - 1);
        reject(Object.assign(new Error("Upstream timed out."), { code: "GATEWAY_TIMEOUT" }));
      }, effectiveTimeout);
      t.pending.set(head.requestId, { requestId: head.requestId, resolve, reject, timer, chunks: [], totalBytes: 0, userId: t.userId, downBytes: 0 });
      t.inFlight += 1; t.upBytes += body.byteLength;
      t.ws.send(JSON.stringify({ type: "request_head", ...head }));
      const CH = 48 * 1024;
      if (body.byteLength === 0) {
        t.ws.send(JSON.stringify({ type: "request_chunk", requestId: head.requestId, data: "", last: true }));
      } else {
        for (let off = 0; off < body.byteLength; off += CH) {
          const sl = body.subarray(off, Math.min(off + CH, body.byteLength));
          t.ws.send(JSON.stringify({ type: "request_chunk", requestId: head.requestId, data: bytesToBase64(sl), last: off + CH >= body.byteLength }));
        }
      }
    });
  }

  async handlePublicRequest(req: Request, url: URL): Promise<Response> {
    this.sweep();
    const cfg = this.getCfg();
    const requestId = newRequestId();
    const started = Date.now();
    const method = req.method.toUpperCase();
    if (!ALLOWED_METHODS.has(method)) return errRes("BAD_REQUEST", `Method ${method} not supported.`, requestId);
    if (this.store.db.settings.maintenanceMode) return errRes("MAINTENANCE_MODE", "Server is in maintenance mode.", requestId);

    let decodedPath: string;
    try { decodedPath = decodeURI(url.pathname); } catch { return errRes("BAD_REQUEST", "Undecodable request path.", requestId); }
    const parsed = parsePublicPath(decodedPath);
    if (!parsed) return errRes("NOT_FOUND", "No tunnel route at this path.", requestId);

    const ip = clientIp(req);
    let tunnel: LiveTunnel | undefined;
    let route: RouteRow | null = null;
    let userId: string | null = null;
    let routePath = "";
    let publicPrefix = `/${parsed.username}`;
    let shareCookie: string | undefined;
    const isBrowserNav = isBrowserNavigation(req.headers.get("accept"), req.headers.get("sec-fetch-mode"));

    if (parsed.username.startsWith("a-")) {
      const sess = this.store.db.anonSessions.find((s) => s.pathToken === parsed.username);
      if (!sess) return errRes("NOT_FOUND", "Anonymous route not found.", requestId);
      if (sess.status !== "active" || sess.expiresAt <= Date.now()) return errRes("ANON_EXPIRED", "Anonymous session expired.", requestId);
      routePath = `/${sess.pathToken}`;
      publicPrefix = routePath;
      tunnel = this.byRoute.get(routePath);
      if (!tunnel) return this.renderOfflinePage(routePath, requestId);
      if (isBrowserNav && (method === "GET" || method === "HEAD") && decodedPath === publicPrefix) {
        return new Response(null, {
          status: 307,
          headers: { location: `${publicPrefix}/${url.search}`, "set-cookie": buildTunnelCtxCookie(publicPrefix), "cache-control": "no-store", "x-request-id": requestId },
        });
      }
    } else {
      const userRoutes = this.store.db.routes.filter((r) => r.usernameLower === parsed.username);
      const resolved = resolveUserRoute(decodedPath, userRoutes);
      route = resolved?.route ?? null;
      if (!route || !resolved) return errRes("NOT_FOUND", "No tunnel route at this path.", requestId);
      const owner = this.store.db.users.find((u) => u.id === route!.userId);
      if (!owner) return errRes("NOT_FOUND", "Route owner not found.", requestId);
      if (owner.status === "pending") return errRes("ACCOUNT_PENDING", "Route owner account is pending approval.", requestId);
      if (owner.status !== "active") return errRes("ACCOUNT_SUSPENDED", "Route owner account is suspended.", requestId);
      routePath = route.slot === 1 ? `/${parsed.username}` : `/${parsed.username}/${route.slot}`;
      publicPrefix = publicRoutePrefixFor(parsed.username, route.slot, route.slug, resolved.matchedBySlug);
      const rlRetry = checkRouteRateLimit(route, ip);
      if (rlRetry > 0) return errRes("RATE_LIMITED", "Route rate limit exceeded.", requestId, { "retry-after": String(rlRetry) });
      if (route.paused) return errRes("MAINTENANCE_MODE", route.offlineMessage || route.offlineTitle || "Route is paused for maintenance.", requestId);
      if (!isMethodAllowed(route, method)) return errRes("METHOD_NOT_ALLOWED", `Method ${method} is not allowed on this route.`, requestId, { allow: (route.allowedMethods || []).join(", ") });
      if (isUserAgentBlocked(route, req.headers.get("user-agent"))) return errRes("FORBIDDEN", "User-Agent is blocked by this route's policy.", requestId);
      if (!isCountryAllowed(route, req.headers.get("cf-ipcountry"), req.headers.get("x-vercel-ip-country"))) return errRes("FORBIDDEN", "Region/country is not permitted by this route's policy.", requestId);
      if (route.cors?.enabled && method === "OPTIONS" && req.headers.get("access-control-request-method")) {
        const corsH = buildCorsHeaders(route, req.headers.get("origin"));
        const reqHdrs = req.headers.get("access-control-request-headers");
        if (reqHdrs && corsH["access-control-allow-origin"]) corsH["access-control-allow-headers"] = reqHdrs.slice(0, 512);
        return new Response(null, { status: 204, headers: { ...corsH, "x-request-id": requestId, "access-control-max-age": "600" } });
      }
      const pol = await enforceRoutePolicy(req, route, ip, requestId);
      if (!pol.allowed) {
        emitWebhook(this.store, owner.id, "route.policy_denied", { routePath, ip, status: pol.status }, this.waitUntil);
        return pol.response;
      }
      shareCookie = pol.setShareCookie;
      parsed.slot = resolved.slot;
      parsed.rest = resolved.rest;
      if (isBrowserNav && (method === "GET" || method === "HEAD") && decodedPath === publicPrefix) {
        const h = new Headers({ location: `${publicPrefix}/${url.search}`, "cache-control": "no-store", "x-request-id": requestId });
        h.append("set-cookie", buildTunnelCtxCookie(publicPrefix));
        if (shareCookie) h.append("set-cookie", shareCookie);
        return new Response(null, { status: 307, headers: h });
      }
      if (route.mockResponse?.enabled) {
        const mBytes = new TextEncoder().encode(route.mockResponse.body || "");
        const corsH = buildCorsHeaders(route, req.headers.get("origin"));
        const outH: Record<string, string> = {
          "content-type": route.mockResponse.contentType || "application/json",
          "x-request-id": requestId,
          "x-tmin-mock": "1",
          ...corsH,
          ...(route.customHeaders?.response || {}),
        };
        stripHeadersRecord(outH, route.removeHeaders);
        const h = new Headers(outH);
        if (shareCookie) h.append("set-cookie", shareCookie);
        const ms = Date.now() - started;
        recordRouteStats(route, route.mockResponse.status, 0, mBytes.byteLength);
        this.store.db.requestLogs.push({ id: newId("rlog"), at: Date.now(), requestId, method, path: url.pathname.slice(0, 512), status: route.mockResponse.status, ms, upBytes: 0, downBytes: mBytes.byteLength, tunnelId: "mock", routeId: route.id });
        const reqH: Record<string, string> = {};
        req.headers.forEach((v, k) => { reqH[k] = v.slice(0, 512); });
        captureInspectorEntry(this.store, cfg, route, { requestId, tunnelId: "mock", method, path: parsed.rest || "/", status: route.mockResponse.status, ms, clientIp: ip, reqHeaders: reqH, resHeaders: outH, reqBody: new Uint8Array(0), resBody: mBytes, upBytes: 0, downBytes: mBytes.byteLength });
        this.store.flush();
        return new Response(method === "HEAD" ? null : mBytes, { status: route.mockResponse.status, headers: h });
      }
      tunnel = this.byRoute.get(routePath);
      if (!tunnel) {
        recordRouteStats(route, 502, 0, 0);
        this.store.flush();
        return this.renderOfflinePage(routePath, requestId, route.offlineTitle);
      }
      const cb = checkCircuit(route);
      if (!cb.allowed) {
        recordRouteStats(route, 503, 0, 0);
        this.store.flush();
        return errRes("CIRCUIT_OPEN", "Route circuit breaker is open. Retry shortly.", requestId, { "retry-after": String(cb.retryAfterSec) });
      }
      const snap = snapshotFor(this.store, owner, cfg);
      const blk = quotaBlockReason(snap);
      if (blk) {
        emitWebhook(this.store, owner.id, "quota.exceeded", { direction: blk, routePath }, this.waitUntil);
        pushWorkerNotification(this.store, owner.id, "quota.exceeded", "Daily quota exhausted", `Your ${blk} bandwidth quota was exhausted on ${routePath}.`, this.emitEvent, { routeId: route.id });
        return errRes(blk === "upload" ? "QUOTA_EXCEEDED_UPLOAD" : "QUOTA_EXCEEDED_DOWNLOAD", "Owner bandwidth quota exhausted for today.", requestId);
      }
      const day = snap.periodStart.slice(0, 10);
      if (cfg.usageWarnPercent > 0 && cfg.usageWarnPercent < 100 && this.quotaWarnedDay.get(owner.id) !== day) {
        const upPct = snap.uploadLimit > 0 ? (snap.uploadUsed / snap.uploadLimit) * 100 : 0;
        const downPct = snap.downloadLimit > 0 ? (snap.downloadUsed / snap.downloadLimit) * 100 : 0;
        const maxPct = Math.max(upPct, downPct);
        if (maxPct >= cfg.usageWarnPercent) {
          this.quotaWarnedDay.set(owner.id, day);
          const pct = Math.round(maxPct);
          emitWebhook(this.store, owner.id, "quota.warning", { percent: pct, routePath }, this.waitUntil);
          pushWorkerNotification(this.store, owner.id, "quota.warning", "Quota warning", `Daily bandwidth usage reached ${pct}% on ${routePath}.`, this.emitEvent, { percent: pct });
        }
      }
      userId = owner.id;
    }

    if ((req.headers.get("upgrade") || "").toLowerCase() === "websocket") {
      return this.handlePublicWs(req, tunnel, parsed, userId, ip);
    }

    const routeMaxBody = route?.maxBodyBytes && route.maxBodyBytes > 0 ? Math.min(route.maxBodyBytes, cfg.maxBodyBytes) : cfg.maxBodyBytes;
    const maxBody = tunnel.anonSessionId ? Math.min(cfg.maxBodyBytes, cfg.anonymousMaxBodyBytes) : routeMaxBody;
    const body = new Uint8Array(await req.arrayBuffer());
    if (body.byteLength > maxBody) return errRes("PAYLOAD_TOO_LARGE", "Request body exceeds the maximum size.", requestId);

    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => {
      if (!HOP_BY_HOP.has(k.toLowerCase())) headers[k] = v.slice(0, 8192);
    });
    if (route?.customHeaders?.request) Object.assign(headers, route.customHeaders.request);
    if (route?.removeHeaders) stripHeadersRecord(headers, route.removeHeaders);
    headers["x-request-id"] = requestId;
    headers["x-forwarded-for"] = ip;
    headers["x-forwarded-proto"] = url.protocol.replace(":", "");

    const fwdPath = applyRewritePrefix(parsed.rest || "/", route?.rewritePrefix) + transformQueryString(url.search, route?.stripQuery, route?.addQuery);
    if (canCacheRequest(route, method, req)) {
      const cached = getCachedResponse(route!.id, fwdPath);
      if (cached) {
        const ch = new Headers(cached.headers);
        ch.set("x-tmin-cache", "HIT");
        ch.set("x-request-id", requestId);
        if (shareCookie) ch.append("set-cookie", shareCookie);
        const ms = Date.now() - started;
        recordRouteStats(route!, cached.status, 0, method === "HEAD" ? 0 : cached.body.byteLength);
        this.store.db.requestLogs.push({ id: newId("rlog"), at: Date.now(), requestId, method, path: url.pathname.slice(0, 512), status: cached.status, ms, upBytes: 0, downBytes: method === "HEAD" ? 0 : cached.body.byteLength, tunnelId: "cache", routeId: route!.id });
        this.store.flush();
        return new Response(method === "HEAD" ? null : cached.body, { status: cached.status, headers: ch });
      }
    }
    try {
      const out = await this.dispatchToTunnel(tunnel, { requestId, method, path: fwdPath, headers, wsUpgrade: false }, body, route ? { timeoutMs: route.timeoutMs, maxBodyBytes: route.maxBodyBytes } : undefined);
      if (userId) addUsage(this.store, userId, body.byteLength, out.body.byteLength);
      const resHeaders = new Headers();
      const safeOutHeaders: Record<string, string> = {};
      const hasMultiCookies = !!(out.setCookies && out.setCookies.length > 0);
      for (const [k, v] of Object.entries(out.headers)) {
        const lk = k.toLowerCase();
        if (HOP_BY_HOP.has(lk)) continue;
        if (hasMultiCookies && lk === "set-cookie") continue;
        resHeaders.set(k, v);
        safeOutHeaders[k] = v;
      }
      if (out.setCookies && out.setCookies.length > 0) {
        for (const c of out.setCookies) resHeaders.append("set-cookie", c);
        safeOutHeaders["set-cookie"] = out.setCookies.join("; ");
      }
      if (route) {
        if (out.status === 502 || out.status === 504) recordCircuitFailure(this.store, route, `HTTP ${out.status}`, this.waitUntil, this.emitEvent);
        else recordCircuitSuccess(route);
        const corsH = buildCorsHeaders(route, req.headers.get("origin"));
        for (const [k, v] of Object.entries(corsH)) { resHeaders.set(k, v); safeOutHeaders[k] = v; }
        if (route.customHeaders?.response) {
          for (const [k, v] of Object.entries(route.customHeaders.response)) { resHeaders.set(k, v); safeOutHeaders[k] = v; }
        }
        if (route.removeHeaders) {
          for (const hk of route.removeHeaders) {
            if (hk.toLowerCase() !== "x-request-id") { resHeaders.delete(hk); delete safeOutHeaders[hk]; }
          }
        }
        recordRouteStats(route, out.status, body.byteLength, out.body.byteLength);
        if (canCacheRequest(route, method, req)) {
          if (method === "GET") setCachedResponse(route, fwdPath, out.status, safeOutHeaders, out.body);
          resHeaders.set("x-tmin-cache", "MISS");
        }
      }
      if (isBrowserNav && out.status >= 300 && out.status < 400) {
        const loc = resHeaders.get("location");
        if (loc) resHeaders.set("location", rewriteTunnelLocation(loc, publicPrefix));
      }
      if (shareCookie) resHeaders.append("set-cookie", shareCookie);
      if (isBrowserNav) resHeaders.append("set-cookie", buildTunnelCtxCookie(publicPrefix));
      resHeaders.set("x-request-id", requestId);
      const ms = Date.now() - started;
      this.store.db.requestLogs.push({ id: newId("rlog"), at: Date.now(), requestId, method, path: url.pathname.slice(0, 512), status: out.status, ms, upBytes: body.byteLength, downBytes: out.body.byteLength, tunnelId: tunnel.id, routeId: route?.id ?? tunnel.anonSessionId ?? "anon" });
      if (route) {
        captureInspectorEntry(this.store, cfg, route, { requestId, tunnelId: tunnel.id, method, path: fwdPath, status: out.status, ms, clientIp: ip, reqHeaders: headers, resHeaders: safeOutHeaders, reqBody: body, resBody: out.body, upBytes: body.byteLength, downBytes: out.body.byteLength });
        if (cfg.inspectorEnabled && route.inspectorEnabled) {
          this.emitEvent("inspector.request", { routeId: route.id, method, path: fwdPath, status: out.status, ms, at: Date.now() }, route.userId);
        }
      }
      this.store.flush();
      return new Response(method === "HEAD" ? null : out.body, { status: out.status, headers: resHeaders });
    } catch (e) {
      const code = ((e as { code?: string }).code || "UPSTREAM_UNAVAILABLE") as "GATEWAY_TIMEOUT" | "ANON_EXPIRED" | "RATE_LIMITED" | "PAYLOAD_TOO_LARGE" | "UPSTREAM_UNAVAILABLE";
      if (route && (code === "UPSTREAM_UNAVAILABLE" || code === "GATEWAY_TIMEOUT")) {
        recordCircuitFailure(this.store, route, code, this.waitUntil, this.emitEvent);
      }
      if (code === "UPSTREAM_UNAVAILABLE") return this.renderOfflinePage(routePath, requestId, route?.offlineTitle);
      return errRes(code, (e as Error).message, requestId);
    }
  }

  private handlePublicWs(req: Request, tunnel: LiveTunnel, parsed: { rest: string }, userId: string | null, ip: string): Response {
    const cfg = this.getCfg();
    const pair = new WebSocketPair();
    const client = pair[0];
    const publicWs = pair[1];
    publicWs.accept();
    const requestId = newRequestId();
    const url = new URL(req.url);
    const fwdPath = (parsed.rest || "/") + url.search;
    const headers: Record<string, string> = {};
    req.headers.forEach((v, k) => { if (!HOP_BY_HOP.has(k.toLowerCase())) headers[k] = v.slice(0, 8192); });
    headers["x-forwarded-for"] = ip;
    headers["x-forwarded-proto"] = url.protocol.replace(":", "");

    const timer = setTimeout(() => cleanup(1000), cfg.wsMaxLifetimeSeconds * 1000);
    const pending: PendingHttp = { requestId, resolve: () => undefined, reject: () => cleanup(1011), timer, chunks: [], totalBytes: 0, wsSocket: publicWs, userId, downBytes: 0 };
    tunnel.pending.set(requestId, pending);
    tunnel.inFlight += 1;
    tunnel.ws.send(JSON.stringify({ type: "request_head", requestId, method: "GET", path: fwdPath, headers, wsUpgrade: true }));

    let closed = false;
    function cleanup(code: number) {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      tunnel.pending.delete(requestId);
      tunnel.inFlight = Math.max(0, tunnel.inFlight - 1);
      try { if (tunnel.ws.readyState === 1) tunnel.ws.send(JSON.stringify({ type: "ws_close", requestId, code })); } catch { undefined; }
      try { if (publicWs.readyState === 1) publicWs.close(code); } catch { undefined; }
    }
    publicWs.addEventListener("message", (ev) => {
      if (closed) return;
      const bytes = typeof ev.data === "string" ? new TextEncoder().encode(ev.data) : new Uint8Array(ev.data as ArrayBuffer);
      if (bytes.byteLength > cfg.wsMaxFrameBytes) { cleanup(1009); return; }
      tunnel.upBytes += bytes.byteLength;
      if (userId) addUsage(this.store, userId, bytes.byteLength, 0);
      try {
        tunnel.ws.send(JSON.stringify({ type: "ws_frame", requestId, data: bytesToBase64(bytes), binary: typeof ev.data !== "string" }));
      } catch {
        cleanup(1011);
      }
    });
    publicWs.addEventListener("close", () => cleanup(1000));
    publicWs.addEventListener("error", () => cleanup(1011));

    return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
  }
}
