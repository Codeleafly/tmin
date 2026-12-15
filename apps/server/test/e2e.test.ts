import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import WebSocket from "ws";
import { boot, http, post, mkUser, mkToken, TunnelClient, startTarget, sleep, type TestServer } from "./helpers";

describe("real end-to-end forwarding", () => {
  let s: TestServer;
  let target: { port: number; close: () => Promise<void> };
  let t: TunnelClient;
  before(async () => {
    s = await boot();
    target = await startTarget();
    const { cookie } = await mkUser(s.base, "gita");
    const token = await mkToken(s.base, cookie);
    t = new TunnelClient(s.base, target.port, { token, slot: 1 });
    const r = await t.registered;
    assert.equal(r.publicUrl, `http://127.0.0.1:${s.port}/gita`);
  });
  after(async () => {
    t.close();
    await target.close();
    await s.close();
  });

  it("GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS + query + headers + cookies", async () => {
    for (const m of ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
      const r = await http(s.base, m, "/gita/echo?x=1&y=two", { body: m === "GET" ? undefined : "hello", headers: { "x-test": "42" } });
      assert.equal(r.status, 200, m);
      const j = r.json as { method: string; path: string; xTest: string; body?: string };
      assert.equal(j.method, m);
      assert.equal(j.path, "/echo?x=1&y=two");
      if (m !== "GET") assert.equal(j.body, "hello");
      assert.equal(j.xTest, "42");
    }
    const h = await http(s.base, "HEAD", "/gita/echo");
    assert.equal(h.status, 200);
    assert.equal(h.body.length, 0);
    // cookies + multi Set-Cookie array preservation + redirects preserved
    const e = await http(s.base, "GET", "/gita/echo");
    assert.ok((e.headers["set-cookie"] || "").includes("sid=abc"));
    const mc = await http(s.base, "GET", "/gita/multi-cookie");
    assert.equal(mc.status, 200);
    assert.equal(mc.setCookies.length, 2);
    assert.ok(mc.setCookies[0].startsWith("a=1;"));
    assert.ok(mc.setCookies[1].includes("Expires=Wed, 21 Oct 2015 07:28:00 GMT"));
    // forwarded headers reflect the real hop (not a hardcoded "https")
    const xf = (await http(s.base, "GET", "/gita/echo")).json as { xfProto: string; xff: string };
    assert.equal(xf.xfProto, "http");
    assert.ok(xf.xff.includes("127.0.0.1"));
    const red = await http(s.base, "GET", "/gita/redirect");
    assert.equal(red.status, 302);
    assert.equal(red.headers.location, "/echo?from=redirect");
  });

  it("status codes + large streaming bodies both ways", async () => {
    assert.equal((await http(s.base, "GET", "/gita/status/418")).status, 418);
    assert.equal((await http(s.base, "GET", "/gita/status/500")).status, 500);
    const big = Buffer.alloc(512 * 1024, "u");
    const up = await http(s.base, "POST", "/gita/upload", { body: big });
    assert.equal((up.json as { received: number }).received, 512 * 1024);
    const down = await http(s.base, "GET", "/gita/stream");
    assert.equal(down.status, 200);
    assert.equal(down.body.length, 2 * 1024 * 1024);
  });

  it("20 simultaneous requests don't mix responses", async () => {
    const results = await Promise.all(
      Array.from({ length: 20 }, (_, i) => http(s.base, "POST", `/gita/echo?n=${i}`, { body: `msg-${i}` })),
    );
    for (let i = 0; i < 20; i++) {
      const j = results[i].json as { path: string; body: string };
      assert.equal(j.path, `/echo?n=${i}`);
      assert.equal(j.body, `msg-${i}`);
    }
  });

  it("offline route shows offline page; unknown route 404", async () => {
    assert.equal((await http(s.base, "GET", "/nobody-here")).status, 404);
    // registered but offline user:
    const { cookie } = await mkUser(s.base, "henry");
    await mkToken(s.base, cookie);
    // reserve slot without connecting
    await post(s.base, "/api/v1/tunnels", { slot: 1 }, { cookie });
    const off = await http(s.base, "GET", "/henry/echo");
    assert.equal(off.status, 502);
    assert.ok(off.body.toString().includes("offline"));
  });

  it("websocket upgrade bridges bidirectionally", async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${s.port}/gita/ws/echo`);
    try {
      const got = await new Promise<string>((resolve, reject) => {
        ws.on("open", () => ws.send("ping-ws"));
        ws.on("message", (m) => resolve(String(m)));
        ws.on("error", reject);
        setTimeout(() => reject(new Error("ws e2e timeout")), 8000).unref?.();
      });
      assert.equal(got, "ping-ws");
    } finally {
      ws.close();
    }
  });

  it("upstream timeout returns 504", async () => {
    const slow = await boot({ REQUEST_TIMEOUT_MS: "800" });
    try {
      const tgt = await startTarget();
      const { cookie } = await mkUser(slow.base, "ivan");
      const token = await mkToken(slow.base, cookie);
      const tc = new TunnelClient(slow.base, tgt.port, { token, slot: 1 });
      await tc.registered;
      const r = await http(slow.base, "GET", "/ivan/slow");
      assert.equal(r.status, 504);
      tc.close();
      await tgt.close();
    } finally {
      await slow.close();
    }
  });
});

describe("anonymous lifecycle", () => {
  let s: TestServer;
  let target: { port: number; close: () => Promise<void> };
  before(async () => {
    s = await boot({ ANONYMOUS_TUNNEL_TTL_SECONDS: "2" });
    target = await startTarget();
  });
  after(async () => {
    await target.close();
    await s.close();
  });

  it("anon serves, then expires server-side; resume keeps ORIGINAL expiry", async () => {
    const a = new TunnelClient(s.base, target.port, { anonymous: true });
    const r = await a.registered;
    assert.ok(r.routePath.startsWith("/a-"));
    assert.ok(r.expiresAt && r.expiresAt - Date.now() <= 2000);
    assert.ok(r.resumeToken, "server must issue resume token");
    const before = await http(s.base, "GET", `${r.routePath}/echo`);
    assert.equal(before.status, 200);
    // resume joins the SAME session without extending expiry
    a.close();
    await sleep(200);
    const b = new TunnelClient(s.base, target.port, { anonymous: true, resumeToken: r.resumeToken });
    const r2 = await b.registered;
    assert.equal(r2.routePath, r.routePath);
    assert.equal(r2.expiresAt, r.expiresAt);
    b.close();
    // wait past TTL → gone (sweeper runs every 300ms in tests)
    await sleep(2500);
    const afterExp = await http(s.base, "GET", `${r.routePath}/echo`);
    assert.equal(afterExp.status, 410, "expired anonymous path must answer 410 Gone");
    assert.equal((afterExp.json as { error: { code: string } }).error.code, "ANON_EXPIRED");
    const row = s.store.db.anonSessions.find((x) => x.pathToken === r.routePath.slice(1));
    assert.equal(row?.status, "expired");
  });

  it("anonymous cannot take slot 2/3", async () => {
    const a = new TunnelClient(s.base, target.port, { anonymous: true, slot: 2 });
    await assert.rejects(() => a.registered);
    a.close();
  });

  it("per-IP anon limit refuses new sessions but allows resume; cooldown then blocks the IP", async () => {
    const ab = await boot({ ANONYMOUS_MAX_PER_IP: "1", ANONYMOUS_ABUSE_BLOCK_SECONDS: "60", ANONYMOUS_TUNNEL_TTL_SECONDS: "60" });
    const tgt = await startTarget();
    try {
      const a = new TunnelClient(ab.base, tgt.port, { anonymous: true });
      const r = await a.registered;
      a.close();
      await sleep(200);
      // reconnecting to your own session works even at the cap
      const a2 = new TunnelClient(ab.base, tgt.port, { anonymous: true, resumeToken: r.resumeToken });
      const r2 = await a2.registered;
      assert.equal(r2.routePath, r.routePath);
      // a fresh (non-resume) start from the same IP is refused…
      const b = new TunnelClient(ab.base, tgt.port, { anonymous: true });
      await assert.rejects(() => b.registered, /ANON_LIMIT_REACHED/);
      // …and the refusal starts the cooldown: even after the session ends, no new starts
      a2.close();
      await sleep(300);
      const c = new TunnelClient(ab.base, tgt.port, { anonymous: true });
      await assert.rejects(() => c.registered, /ANON_LIMIT_REACHED/);
      c.close();
    } finally {
      await tgt.close();
      await ab.close();
    }
  });
});

describe("slots 1..10, TCP tunnels, and HTTP/2", () => {
  it("supports slots up to 10 when maxTunnels allows", async () => {
    const s = await boot({ FREE_MAX_CONCURRENT_TUNNELS: "10" });
    const tgt = await startTarget();
    try {
      const { cookie } = await mkUser(s.base, "slotuser");
      const token = await mkToken(s.base, cookie);
      const tc = new TunnelClient(s.base, tgt.port, { token, slot: 10 });
      const reg = await tc.registered;
      assert.equal(reg.routePath, "/slotuser/10");
      const r = await http(s.base, "GET", "/slotuser/10/echo");
      assert.equal(r.status, 200);
      tc.close();
    } finally {
      await tgt.close();
      await s.close();
    }
  });

  it("TCP tunnel forwards raw TCP streams bidirectionally and meters usage", async () => {
    const net = require("node:net") as typeof import("node:net");
    const s = await boot({ TCP_TUNNEL_ENABLED: "true", TCP_PORT_MIN: "0", TCP_PORT_MAX: "0" });
    const echoServer = net.createServer((sock) => {
      sock.on("data", (d) => sock.write(Buffer.concat([Buffer.from("echo:"), d])));
    });
    await new Promise<void>((r) => echoServer.listen(0, "127.0.0.1", r));
    const localPort = (echoServer.address() as { port: number }).port;
    try {
      const { cookie, user } = await mkUser(s.base, "tcpuser");
      const token = await mkToken(s.base, cookie);
      const ws = new WebSocket(s.base.replace(/^http/, "ws") + "/tunnel");
      const localConns = new Map<string, import("node:net").Socket>();

      const reg = await new Promise<{ tunnelId: string; publicPort: number; publicUrl: string }>((resolve, reject) => {
        ws.on("open", () => {
          ws.send(JSON.stringify({ type: "hello", protocolVersion: 1, auth: { mode: "token", token }, clientVersion: "test/1.0" }));
        });
        ws.on("message", (raw) => {
          const f = JSON.parse(String(raw)) as Record<string, unknown>;
          if (f.type === "welcome") {
            ws.send(JSON.stringify({ type: "register_tcp", localPort }));
          } else if (f.type === "registered_tcp") {
            resolve(f as unknown as { tunnelId: string; publicPort: number; publicUrl: string });
          } else if (f.type === "tcp_open") {
            const connId = String(f.connId);
            const ls = net.connect({ host: "127.0.0.1", port: localPort }, () => {
              ws.send(JSON.stringify({ type: "tcp_opened", connId }));
            });
            localConns.set(connId, ls);
            ls.on("data", (d) => ws.send(JSON.stringify({ type: "tcp_data", connId, data: d.toString("base64") })));
            ls.on("close", () => { localConns.delete(connId); ws.send(JSON.stringify({ type: "tcp_close", connId })); });
          } else if (f.type === "tcp_data") {
            localConns.get(String(f.connId))?.write(Buffer.from(String(f.data), "base64"));
          } else if (f.type === "tcp_close") {
            localConns.get(String(f.connId))?.end();
            localConns.delete(String(f.connId));
          } else if (f.type === "error") {
            reject(new Error(`${f.code}: ${f.message}`));
          }
        });
        ws.on("error", reject);
      });

      assert.ok(reg.publicPort > 0);
      assert.ok(reg.publicUrl.startsWith("tcp://"));

      const reply = await new Promise<string>((resolve, reject) => {
        const client = net.connect({ host: "127.0.0.1", port: reg.publicPort }, () => {
          client.write("hello-tcp");
        });
        client.on("data", (d) => {
          client.end();
          resolve(d.toString("utf8"));
        });
        client.on("error", reject);
        setTimeout(() => reject(new Error("tcp timeout")), 5000).unref?.();
      });
      assert.equal(reply, "echo:hello-tcp");
      await sleep(100);
      s.flush();
      const usageRow = s.store.db.usage.find((u) => u.userId === user.id);
      assert.ok(usageRow && usageRow.up >= 9 && usageRow.down >= 14);

      for (const c of localConns.values()) c.destroy();
      ws.close();
    } finally {
      await new Promise<void>((r) => echoServer.close(() => r()));
      await s.close();
    }
  });

  it("HTTP/2 server mode serves requests over node:http2", async () => {
    const http2 = require("node:http2") as typeof import("node:http2");
    const s = await boot({ HTTP2_ENABLED: "true" });
    try {
      const client = http2.connect(s.base);
      const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = client.request({ ":method": "GET", ":path": "/health" });
        let status = 0;
        const chunks: Buffer[] = [];
        req.on("response", (h) => { status = Number(h[":status"]) || 0; });
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => resolve({ status, body: Buffer.concat(chunks).toString("utf8") }));
        req.on("error", reject);
        req.end();
      });
      client.close();
      assert.equal(res.status, 200);
      assert.ok(JSON.parse(res.body).ok === true);
    } finally {
      await s.close();
    }
  });
});
