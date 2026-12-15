/**
 * TCP tunnel session: outbound WS -> server, local TCP socket forwarding, reconnect.
 */
import WebSocket from "ws";
import * as net from "node:net";
import { PROTOCOL_VERSION, validateServerFrame, asServerFrame } from "../../../packages/protocol/src/index";
import type { CliConfig } from "./config";
import { loadConfig, saveConfig, addRuntime, removeRuntime } from "./config";

export interface TcpOptions {
  port: number;
  anonymous: boolean;
  targetHost: string;
  json: boolean;
  signal?: AbortSignal;
}

function wsUrl(server: string): string {
  const u = new URL(server.replace(/\/$/, "") + "/tunnel");
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  return u.toString();
}

function backoff(attempt: number): number {
  const base = Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5));
  return Math.floor(base * (0.7 + Math.random() * 0.6));
}

function out(json: boolean, obj: unknown, text: string): void {
  if (json) console.log(JSON.stringify(obj));
  else console.log(text);
}

export async function runTcpTunnel(cfg: CliConfig, opt: TcpOptions): Promise<number> {
  if (!Number.isInteger(opt.port) || opt.port < 1 || opt.port > 65535) {
    console.error("Invalid port. Use 1..65535.");
    return 2;
  }
  if (!opt.anonymous && !cfg.token) {
    console.error("Not logged in. Run `tmin login` or use --anonymous.");
    return 2;
  }

  let attempt = 0;
  let stopped = opt.signal?.aborted ?? false;
  let currentTunnelId: string | null = null;
  let activeWs: WebSocket | null = null;
  let retryTimer: NodeJS.Timeout | null = null;
  let resolveRetrySleep: (() => void) | null = null;

  const triggerStop = async (exitOnDone: boolean) => {
    if (stopped) return;
    stopped = true;
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
      resolveRetrySleep?.();
    }
    if (activeWs) {
      try {
        if (activeWs.readyState === 1) activeWs.send(JSON.stringify({ type: "bye" }));
        activeWs.close(1000, "cli-stop");
      } catch {
        undefined;
      }
    }
    if (currentTunnelId) await removeRuntime(currentTunnelId).catch(() => undefined);
    if (exitOnDone) process.exit(0);
  };

  const onSigInt = () => void triggerStop(true);
  const onSigTerm = () => void triggerStop(true);
  if (!opt.signal) {
    process.once("SIGINT", onSigInt);
    process.once("SIGTERM", onSigTerm);
  } else {
    opt.signal.addEventListener("abort", () => void triggerStop(false), { once: true });
  }

  try {
    for (;;) {
      if (stopped) return 0;
      const code = await once(cfg, opt);
      if (code === "fatal") return 1;
      if (stopped) return 0;
      attempt++;
      const wait = backoff(attempt);
      out(opt.json, { event: "reconnecting", attempt, waitMs: wait }, `Connection lost. Reconnecting in ${(wait / 1000).toFixed(1)}s (attempt ${attempt})…`);
      await new Promise<void>((r) => {
        resolveRetrySleep = r;
        retryTimer = setTimeout(() => {
          retryTimer = null;
          resolveRetrySleep = null;
          r();
        }, wait);
      });
      if (stopped) return 0;
      cfg = await loadConfig();
    }
  } finally {
    if (!opt.signal) {
      process.off("SIGINT", onSigInt);
      process.off("SIGTERM", onSigTerm);
    }
  }

  async function once(c: CliConfig, o: TcpOptions): Promise<"fatal" | "retry"> {
    return new Promise((resolve) => {
      let resolved = false;
      const settle = (v: "fatal" | "retry") => {
        if (resolved) return;
        resolved = true;
        resolve(v);
      };

      const ws = new WebSocket(wsUrl(c.server), { handshakeTimeout: 10_000 });
      activeWs = ws;
      const conns = new Map<string, { sock: net.Socket; connected: boolean; queue: Buffer[]; queuedBytes: number; closed: boolean }>();
      let registered: { tunnelId: string; publicPort: number; publicHost: string; publicUrl: string; expiresAt: number | null; anonymous: boolean } | null = null;
      let helloOk = false;
      let helloTimer: NodeJS.Timeout | null = null;
      let lastServerBeat = Date.now();
      const resumeKey = `anon:${c.server}`;

      const beatTimer = setInterval(() => {
        if (ws.readyState !== 1) return;
        if (Date.now() - lastServerBeat > 65_000) {
          try { ws.close(4408, "heartbeat-timeout"); } catch { undefined; }
          return;
        }
        ws.send(JSON.stringify({ type: "heartbeat", at: Date.now() }));
      }, 20_000);
      beatTimer.unref?.();

      const send = (f: unknown) => {
        if (ws.readyState === 1) ws.send(JSON.stringify(f));
      };

      ws.on("open", () => {
        attempt = 0;
        if (o.anonymous) {
          const resume = c.anonResume[resumeKey];
          send({
            type: "hello",
            protocolVersion: PROTOCOL_VERSION,
            auth: resume ? { mode: "anonymous", resumeToken: resume } : { mode: "anonymous" },
            clientVersion: "cli/1.0.1",
          });
        } else {
          send({
            type: "hello",
            protocolVersion: PROTOCOL_VERSION,
            auth: { mode: "token", token: c.token },
            clientVersion: "cli/1.0.1",
          });
        }
        helloTimer = setTimeout(() => {
          if (!helloOk) {
            out(o.json, { event: "error", message: "Server did not answer hello." }, "Error: Server did not answer hello.");
            try { ws.close(); } catch { undefined; }
          }
        }, 10_000);
        helloTimer.unref?.();
      });

      ws.on("message", (raw) => {
        let f: unknown;
        try { f = JSON.parse(String(raw)); } catch { return; }
        if (validateServerFrame(f)) return;
        const frame = asServerFrame(f);
        switch (frame.type) {
          case "welcome":
            helloOk = true;
            if (helloTimer) { clearTimeout(helloTimer); helloTimer = null; }
            send({ type: "register_tcp", localPort: o.port, target: `tcp://${o.targetHost}:${o.port}` });
            break;
          case "registered_tcp":
            helloOk = true;
            if (helloTimer) { clearTimeout(helloTimer); helloTimer = null; }
            currentTunnelId = frame.tunnelId;
            registered = {
              tunnelId: frame.tunnelId,
              publicPort: frame.publicPort,
              publicHost: frame.publicHost,
              publicUrl: frame.publicUrl,
              expiresAt: frame.expiresAt,
              anonymous: frame.anonymous,
            };
            if (frame.anonymous && frame.resumeToken) {
              c.anonResume = { ...c.anonResume, [resumeKey]: frame.resumeToken };
              void saveConfig(c).catch(() => undefined);
            }
            void addRuntime({
              tunnelId: frame.tunnelId,
              routePath: `tcp:${frame.publicPort}`,
              publicUrl: frame.publicUrl,
              slot: 0,
              localPort: o.port,
              anonymous: frame.anonymous,
              expiresAt: frame.expiresAt,
              startedAt: Date.now(),
              pid: process.pid,
            }).catch(() => undefined);
            out(
              o.json,
              { event: "connected", proto: "tcp", ...registered, local: `${o.targetHost}:${o.port}` },
              `\n  ✓ TCP Forwarding ${frame.publicUrl}  →  ${o.targetHost}:${o.port}\n  Press Ctrl+C to stop.\n`,
            );
            break;
          case "tcp_open": {
            const sock = net.connect({ host: o.targetHost, port: o.port });
            const entry = { sock, connected: false, queue: [] as Buffer[], queuedBytes: 0, closed: false };
            conns.set(frame.connId, entry);
            const closeLocal = (errMsg?: string) => {
              if (entry.closed) return;
              entry.closed = true;
              conns.delete(frame.connId);
              try { sock.destroy(); } catch { undefined; }
              send({ type: "tcp_close", connId: frame.connId, ...(errMsg ? { error: errMsg.slice(0, 200) } : {}) });
            };
            sock.on("connect", () => {
              if (entry.closed) return;
              entry.connected = true;
              send({ type: "tcp_opened", connId: frame.connId });
              for (const q of entry.queue) sock.write(q);
              entry.queue = [];
              entry.queuedBytes = 0;
            });
            sock.on("data", (buf: Buffer) => {
              if (entry.closed || ws.readyState !== 1) return;
              const CH = 48 * 1024;
              for (let off = 0; off < buf.length; off += CH) {
                send({ type: "tcp_data", connId: frame.connId, data: buf.subarray(off, Math.min(off + CH, buf.length)).toString("base64") });
              }
            });
            sock.on("end", () => closeLocal());
            sock.on("close", () => closeLocal());
            sock.on("error", (e) => closeLocal(e.message));
            break;
          }
          case "tcp_data": {
            const entry = conns.get(frame.connId);
            if (!entry || entry.closed) break;
            const buf = Buffer.from(frame.data, "base64");
            if (entry.connected) {
              entry.sock.write(buf);
            } else if (entry.queuedBytes + buf.length <= 1024 * 1024) {
              entry.queue.push(buf);
              entry.queuedBytes += buf.length;
            }
            break;
          }
          case "tcp_close": {
            const entry = conns.get(frame.connId);
            if (!entry) break;
            entry.closed = true;
            conns.delete(frame.connId);
            try { entry.sock.end(); } catch { undefined; }
            break;
          }
          case "heartbeat":
            lastServerBeat = Date.now();
            send({ type: "heartbeat", at: Date.now() });
            break;
          case "heartbeat_ack":
            lastServerBeat = Date.now();
            break;
          case "shutdown":
            out(o.json, { event: "shutdown", reason: frame.reason }, `Server: ${frame.reason}`);
            try { ws.close(); } catch { undefined; }
            if (frame.reconnectMs === 0) {
              if (registered) void removeRuntime(registered.tunnelId).catch(() => undefined);
              stopped = true;
              settle("fatal");
            }
            break;
          case "error":
            if (frame.fatal) {
              out(o.json, { event: "fatal", code: frame.code, message: frame.message }, `Error [${frame.code}]: ${frame.message}`);
              try { ws.close(); } catch { undefined; }
              if (registered) void removeRuntime(registered.tunnelId).catch(() => undefined);
              stopped = true;
              settle("fatal");
            } else {
              out(o.json, { event: "server-error", code: frame.code, message: frame.message }, `Error [${frame.code}]: ${frame.message}`);
            }
            break;
        }
      });

      ws.on("close", () => {
        if (activeWs === ws) activeWs = null;
        if (helloTimer) { clearTimeout(helloTimer); helloTimer = null; }
        clearInterval(beatTimer);
        for (const c of conns.values()) {
          c.closed = true;
          try { c.sock.destroy(); } catch { undefined; }
        }
        conns.clear();
        if (registered) void removeRuntime(registered.tunnelId).catch(() => undefined);
        settle("retry");
      });

      ws.on("error", (e) => {
        if (!helloOk && !registered) {
          out(o.json, { event: "error", message: String(e.message || e) }, `Connection failed: ${e.message}. Run \`tmin doctor\`.`);
        }
      });
    });
  }
}
