/**
 * Integration + E2E tests for Agent 2 features:
 * chat (REST + WS), custom/random slugs, tunnelUrl/admin routing fix,
 * CORS, pause, rate-limit, denylist, mock response, rewrite, removeHeaders, live stats,
 * 2FA/TOTP, token scopes + rotation, profile/export, inspector HAR/pin,
 * SSE stream, announcement, bulk approve, audit export, and CLI power commands.
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import WebSocket from "ws";
import { boot, http, post, mkUser, mkToken, TunnelClient, startTarget, sleep, type TestServer } from "./helpers";
import { totpCodeForStep } from "../src/auth/totp";
import { totpCounter } from "../../../packages/shared/src/totp";

const CLI = resolve(__dirname, "../../cli/src/index.js");

function runCliAsync(env: Record<string, string>, args: string[]): Promise<unknown> {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString()));
    child.stderr.on("data", (d: Buffer) => (err += d.toString()));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`CLI timed out: ${args.join(" ")}`));
    }, 10_000);
    timer.unref?.();
    child.once("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        reject(new Error(`CLI exited ${code}: ${err || out}`));
        return;
      }
      const trimmed = out.trim();
      if (!trimmed) {
        resolvePromise({});
        return;
      }
      try {
        resolvePromise(JSON.parse(trimmed));
      } catch {
        resolvePromise({ raw: trimmed });
      }
    });
  });
}

async function startAnyPathTarget(): Promise<{ port: number; close: () => Promise<void> }> {
  const srv = createServer((req, res) => {
    if (req.url === "/redirect") {
      res.writeHead(302, { location: "/echo?from=redirect" });
      res.end();
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      method: req.method,
      path: req.url,
      xTest: req.headers["x-test"] || null,
      xStripMe: req.headers["x-strip-me"] || null,
    }));
  });
  await new Promise<void>((r) => srv.listen(0, r));
  const port = (srv.address() as { port: number }).port;
  return { port, close: () => new Promise((r) => srv.close(() => r())) };
}

describe("advanced route controls, slugs & tunnelUrl/admin fix", () => {
  let s: TestServer;
  let target: { port: number; close: () => Promise<void> };
  let aliceCookie: string;
  let aliceToken: string;
  let t1: TunnelClient;
  let t2: TunnelClient;

  before(async () => {
    s = await boot();
    target = await startAnyPathTarget();
    const u = await mkUser(s.base, "alice");
    aliceCookie = u.cookie;
    aliceToken = await mkToken(s.base, aliceCookie);
    t1 = new TunnelClient(s.base, target.port, { token: aliceToken, slot: 1 });
    await t1.registered;
    t2 = new TunnelClient(s.base, target.port, { token: aliceToken, slot: 2 });
    await t2.registered;
  });
  after(async () => {
    t1.close();
    t2.close();
    await target.close();
    await s.close();
  });

  it("supports custom slugs, random slugs, and segment-aware resolution", async () => {
    const randRes = await post(s.base, "/api/v1/routes", { random: true }, { cookie: aliceCookie });
    assert.equal(randRes.status, 201);
    const randRoute = (randRes.json as { route: { id: string; slot: number; slug: string; aliasUrl: string } }).route;
    assert.ok(randRoute.slug.startsWith("r-"));
    assert.ok(randRoute.aliasUrl.endsWith(`/${randRoute.slug}`));

    const routesRes = await http(s.base, "GET", "/api/v1/me/routes", { cookie: aliceCookie });
    const slot2 = (routesRes.json as { routes: Array<{ id: string; slot: number }> }).routes.find((r) => r.slot === 2)!;
    const pol = await http(s.base, "PATCH", `/api/v1/routes/${slot2.id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ slug: "myapp" }),
    });
    assert.equal(pol.status, 200);
    assert.equal((pol.json as { route: { slug: string } }).route.slug, "myapp");

    const dup = await http(s.base, "PATCH", `/api/v1/routes/${randRoute.id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ slug: "myapp" }),
    });
    assert.equal(dup.status, 409);

    const hit = await http(s.base, "GET", "/alice/myapp/echo");
    assert.equal(hit.status, 200);
    assert.equal((hit.json as { path: string }).path, "/echo");
    const nonSub = await http(s.base, "GET", "/alice/myapp2/echo");
    assert.equal(nonSub.status, 200);
    assert.equal((nonSub.json as { path: string }).path, "/myapp2/echo");
  });

  it("fixes tunnelUrl/admin browser routing while keeping direct /admin intact", async () => {
    const directAdmin = await http(s.base, "GET", "/admin", { headers: { accept: "text/html" } });
    assert.equal(directAdmin.status, 200);
    assert.ok(directAdmin.body.toString().includes("Administration"));

    const rootNoSlash = await http(s.base, "GET", "/alice", { headers: { accept: "text/html" } });
    assert.equal(rootNoSlash.status, 307);
    assert.equal(rootNoSlash.headers.location, "/alice/");
    assert.ok(rootNoSlash.setCookies.some((c) => c.startsWith("tmin_tunnel_ctx=%2Falice")));

    const browRed = await http(s.base, "GET", "/alice/redirect", { headers: { accept: "text/html" } });
    assert.equal(browRed.status, 302);
    assert.equal(browRed.headers.location, "/alice/echo?from=redirect");

    const rawRed = await http(s.base, "GET", "/alice/redirect");
    assert.equal(rawRed.status, 302);
    assert.equal(rawRed.headers.location, "/echo?from=redirect");

    const fromTunAdmin = await http(s.base, "GET", "/admin", {
      headers: {
        accept: "text/html",
        host: `127.0.0.1:${s.port}`,
        referer: `${s.base}/alice/`,
      },
    });
    assert.equal(fromTunAdmin.status, 307);
    assert.equal(fromTunAdmin.headers.location, "/alice/admin");

    const fromSlugAdmin = await http(s.base, "GET", "/admin", {
      headers: {
        accept: "text/html",
        host: `127.0.0.1:${s.port}`,
        referer: `${s.base}/alice/myapp/`,
      },
    });
    assert.equal(fromSlugAdmin.status, 307);
    assert.equal(fromSlugAdmin.headers.location, "/alice/myapp/admin");

    const fromDashAdmin = await http(s.base, "GET", "/admin", {
      headers: {
        accept: "text/html",
        host: `127.0.0.1:${s.port}`,
        referer: `${s.base}/dashboard`,
      },
    });
    assert.equal(fromDashAdmin.status, 200);
    assert.ok(fromDashAdmin.body.toString().includes("Administration"));
  });

  it("enforces CORS, rewritePrefix, removeHeaders, denylist, rateLimit, pause, mockResponse, and live stats", async () => {
    const routesRes = await http(s.base, "GET", "/api/v1/me/routes", { cookie: aliceCookie });
    const r2 = (routesRes.json as { routes: Array<{ id: string; slot: number }> }).routes.find((r) => r.slot === 2)!;

    await http(s.base, "PATCH", `/api/v1/routes/${r2.id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        cors: { enabled: true, origins: ["https://app.example.com"], methods: ["GET", "POST"], credentials: true },
        rewritePrefix: "/api",
        removeHeaders: ["x-strip-me"],
        inspectorEnabled: true,
      }),
    });

    const pre = await http(s.base, "OPTIONS", "/alice/2/echo", {
      headers: { origin: "https://app.example.com", "access-control-request-method": "POST" },
    });
    assert.equal(pre.status, 204);
    assert.equal(pre.headers["access-control-allow-origin"], "https://app.example.com");
    assert.equal(pre.headers["access-control-allow-credentials"], "true");

    const fwd = await http(s.base, "GET", "/alice/2/echo", {
      headers: { origin: "https://app.example.com", "x-strip-me": "secret", "x-test": "keep" },
    });
    assert.equal(fwd.status, 200);
    assert.equal(fwd.headers["access-control-allow-origin"], "https://app.example.com");
    const j = fwd.json as { path: string; xTest: string; xStripMe: string | null };
    assert.equal(j.path, "/api/echo");
    assert.equal(j.xTest, "keep");
    assert.equal(j.xStripMe, null);

    const det = await http(s.base, "GET", `/api/v1/routes/${r2.id}`, { cookie: aliceCookie });
    assert.ok((det.json as { route: { stats: { requestsCount: number } } }).route.stats.requestsCount >= 1);

    await http(s.base, "PATCH", `/api/v1/routes/${r2.id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ paused: true, offlineMessage: "Deploying v2" }),
    });
    const paused = await http(s.base, "GET", "/alice/2/echo");
    assert.equal(paused.status, 503);
    assert.ok(paused.body.toString().includes("Deploying v2"));

    await http(s.base, "PATCH", `/api/v1/routes/${r2.id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ paused: false }),
    });
    const slot4Res = await post(s.base, "/api/v1/routes", { slot: 4 }, { cookie: aliceCookie });
    const r4Id = (slot4Res.json as { route: { id: string } }).route.id;
    await http(s.base, "PATCH", `/api/v1/routes/${r4Id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ mockResponse: { enabled: true, status: 201, contentType: "application/json", body: '{"mock":true}' } }),
    });
    const mockOut = await http(s.base, "GET", "/alice/4/anything");
    assert.equal(mockOut.status, 201);
    assert.equal((mockOut.json as { mock: boolean }).mock, true);

    await http(s.base, "PATCH", `/api/v1/routes/${r4Id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rateLimitPerMin: 2 }),
    });
    assert.equal((await http(s.base, "GET", "/alice/4/a")).status, 201);
    assert.equal((await http(s.base, "GET", "/alice/4/b")).status, 201);
    assert.equal((await http(s.base, "GET", "/alice/4/c")).status, 429);

    await http(s.base, "PATCH", `/api/v1/routes/${r4Id}/policy`, {
      cookie: aliceCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ rateLimitPerMin: 0, denylist: ["127.0.0.1"] }),
    });
    assert.equal((await http(s.base, "GET", "/alice/4/a")).status, 403);
  });
});

describe("2FA, token scopes/rotation, chat, SSE, inspector HAR/pin, admin power & CLI", () => {
  let s: TestServer;
  let adminCookie: string;
  let bobCookie: string;
  let bobToken: string;

  before(async () => {
    s = await boot();
    const u = await mkUser(s.base, "bob");
    bobCookie = u.cookie;
    bobToken = await mkToken(s.base, bobCookie);
    adminCookie = await new Promise<string>((resolvePromise, reject) => {
      const url = new URL("/api/v1/auth/login", s.base);
      const r = (require("node:http") as typeof import("node:http")).request(url, { method: "POST", headers: { "content-type": "application/json" } }, (res) => {
        res.resume();
        res.on("end", () => resolvePromise((res.headers["set-cookie"]?.[0] || "").split(";")[0]));
      });
      r.on("error", reject);
      r.write(JSON.stringify({ login: "admin", password: "Adminpass1!" }));
      r.end();
    });
  });
  after(async () => {
    await s.close();
  });

  it("enforces 2FA TOTP setup, login challenge, verify, and disable", async () => {
    const setup = await post(s.base, "/api/v1/auth/totp/setup", {}, { cookie: bobCookie });
    assert.equal(setup.status, 200);
    const { secret, otpauthUrl } = setup.json as { secret: string; otpauthUrl: string };
    assert.ok(otpauthUrl.startsWith("otpauth://totp/"));

    const code = totpCodeForStep(secret, totpCounter(Date.now(), 30));
    const verify = await post(s.base, "/api/v1/auth/totp/verify", { code }, { cookie: bobCookie });
    assert.equal(verify.status, 200);

    const noCode = await post(s.base, "/api/v1/auth/login", { login: "bob", password: "Password1!" });
    assert.equal(noCode.status, 401);
    assert.equal((noCode.json as { error: { code: string } }).error.code, "TOTP_REQUIRED");

    const badCode = await post(s.base, "/api/v1/auth/login", { login: "bob", password: "Password1!", totpCode: "000001" });
    if (code !== "000001") assert.equal(badCode.status, 401);

    const okLogin = await post(s.base, "/api/v1/auth/login", { login: "bob", password: "Password1!", totpCode: code });
    assert.equal(okLogin.status, 200);

    const dis = await post(s.base, "/api/v1/auth/totp/disable", { code }, { cookie: bobCookie });
    assert.equal(dis.status, 200);
  });

  it("enforces granular token scopes, token rotation, profile update, and data export", async () => {
    const badScope = await post(s.base, "/api/v1/tokens", { name: "bad", scopes: ["admin"] }, { cookie: bobCookie });
    assert.equal(badScope.status, 403);

    const readTokRes = await post(s.base, "/api/v1/tokens", { name: "ro", scopes: ["read"] }, { cookie: bobCookie });
    assert.equal(readTokRes.status, 201);
    const readTok = (readTokRes.json as { token: { id: string }; secret: string }).secret;
    const readTokId = (readTokRes.json as { token: { id: string } }).token.id;
    assert.equal((await http(s.base, "GET", "/api/v1/me", { token: readTok })).status, 200);
    assert.equal((await post(s.base, "/api/v1/routes", { slot: 5 }, { token: readTok })).status, 403);

    const rot = await post(s.base, `/api/v1/tokens/${readTokId}/rotate`, {}, { cookie: bobCookie });
    assert.equal(rot.status, 200);
    const newSecret = (rot.json as { secret: string }).secret;
    assert.notEqual(newSecret, readTok);
    assert.equal((await http(s.base, "GET", "/api/v1/me", { token: readTok })).status, 401);
    assert.equal((await http(s.base, "GET", "/api/v1/me", { token: newSecret })).status, 200);

    const upd = await http(s.base, "PATCH", "/api/v1/me", {
      cookie: bobCookie,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "bob-new@example.com" }),
    });
    assert.equal(upd.status, 200);
    assert.equal((upd.json as { user: { email: string } }).user.email, "bob-new@example.com");

    const exp = await http(s.base, "GET", "/api/v1/me/export", { cookie: bobCookie });
    assert.equal(exp.status, 200);
    assert.ok((exp.json as { exportedAt: string; user: { email: string } }).exportedAt);
  });

  it("supports real-time chat REST + WS, SSE stream, inspector HAR/pin, and admin power endpoints", async () => {
    const target = await startTarget();
    const tun = new TunnelClient(s.base, target.port, { token: bobToken, slot: 1 });
    let chatWs: WebSocket | null = null;
    try {
      chatWs = new WebSocket(s.base.replace(/^http/, "ws") + `/api/v1/chat/ws?room=${encodeURIComponent("#bob")}&token=${encodeURIComponent(bobToken)}`);
      const wsHist = await new Promise<{ type: string; room: string }>((resolvePromise, reject) => {
        chatWs!.on("message", (d) => {
          const f = JSON.parse(String(d)) as { type: string; room: string };
          if (f.type === "history") resolvePromise(f);
        });
        chatWs!.on("error", reject);
        setTimeout(() => reject(new Error("chat ws timeout")), 5000).unref?.();
      });
      assert.equal(wsHist.room, "#bob");

      const wsMsgPromise = new Promise<{ message: { id: string; text: string } }>((resolvePromise, reject) => {
        chatWs!.on("message", (d) => {
          const f = JSON.parse(String(d)) as { type: string; message?: { id: string; text: string } };
          if (f.type === "message" && f.message) resolvePromise({ message: f.message });
        });
        setTimeout(() => reject(new Error("chat broadcast timeout")), 5000).unref?.();
      });
      const posted = await post(s.base, "/api/v1/chat/messages", { room: "#bob", text: "hello room" }, { cookie: bobCookie });
      assert.equal(posted.status, 201);
      const gotWs = await wsMsgPromise;
      assert.equal(gotWs.message.text, "hello room");
      chatWs.close();
      chatWs = null;

      const sse = await http(s.base, "GET", "/api/v1/events/stream?once=1", { cookie: bobCookie });
      assert.equal(sse.status, 200);
      assert.ok(sse.body.toString().includes("event: ready"));

      await tun.registered;
      const routesRes = await http(s.base, "GET", "/api/v1/me/routes", { cookie: bobCookie });
      const rId = (routesRes.json as { routes: Array<{ id: string }> }).routes[0].id;
      await http(s.base, "PATCH", `/api/v1/routes/${rId}/policy`, {
        cookie: bobCookie,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ inspectorEnabled: true }),
      });
      await http(s.base, "GET", "/bob/echo");
      const listInsp = await http(s.base, "GET", "/api/v1/inspector/requests", { cookie: bobCookie });
      const inspId = (listInsp.json as { requests: Array<{ id: string }> }).requests[0].id;
      const pin = await post(s.base, `/api/v1/inspector/requests/${inspId}/pin`, { pinned: true }, { cookie: bobCookie });
      assert.equal(pin.status, 200);
      assert.equal((pin.json as { request: { pinned: boolean } }).request.pinned, true);
      const har = await http(s.base, "GET", "/api/v1/inspector/export", { cookie: bobCookie });
      assert.equal(har.status, 200);
      assert.equal((har.json as { log: { version: string; entries: unknown[] } }).log.version, "1.2");
      assert.ok((har.json as { log: { entries: unknown[] } }).log.entries.length >= 1);

      const annSet = await post(s.base, "/api/v1/admin/announcement", { text: "Planned maintenance tonight", level: "warn" }, { cookie: adminCookie });
      assert.equal(annSet.status, 200);
      const annGet = await http(s.base, "GET", "/api/v1/announcement");
      assert.equal((annGet.json as { announcement: { text: string } }).announcement.text, "Planned maintenance tonight");

      const regPend = await post(s.base, "/api/v1/auth/register", { username: "pend1", email: "pend1@x.com", password: "Password1!" });
      assert.equal(regPend.status, 201);
      const bulk = await post(s.base, "/api/v1/admin/users/approve-all", {}, { cookie: adminCookie });
      assert.equal(bulk.status, 200);
      assert.ok((bulk.json as { approvedCount: number }).approvedCount >= 1);

      const csv = await http(s.base, "GET", "/api/v1/admin/audit-logs/export?format=csv", { cookie: adminCookie });
      assert.equal(csv.status, 200);
      assert.ok(csv.body.toString().startsWith("at,actor,action,target,result,ip"));

      const home = mkdtempSync(join(tmpdir(), "tmin-cli-feat-"));
      const env = { HOME: home, TMIN_CONFIG_DIR: join(home, ".tmin") };
      await runCliAsync(env, ["config", "set", "server", s.base]);
      await runCliAsync(env, ["login", "--token", bobToken]);

      const who = await runCliAsync(env, ["whoami", "--json"]) as { user: { username: string }; scopes: string[] };
      assert.equal(who.user.username, "bob");
      assert.ok(who.scopes.includes("api"));

      const cliChat = await runCliAsync(env, ["chat", "--room", "general", "--send", "cli hello", "--json"]) as { message: { text: string } };
      assert.equal(cliChat.message.text, "cli hello");

      const cliInsp = await runCliAsync(env, ["inspect", "--limit", "5", "--json"]) as { requests: Array<{ id: string }> };
      assert.ok(cliInsp.requests.length >= 1);

      const cliRep = await runCliAsync(env, ["replay", inspId, "--json"]) as { replayed: { status: number } };
      assert.equal(cliRep.replayed.status, 200);

      const cliLogs = await runCliAsync(env, ["logs", "--json"]) as { logs: unknown[] };
      assert.ok(cliLogs.logs.length >= 1);

      const whAdd = await runCliAsync(env, ["webhook", "add", "https://example.com/cli-hook", "--json"]) as { webhook: { id: string } };
      const whList = await runCliAsync(env, ["webhook", "list", "--json"]) as { webhooks: Array<{ id: string }> };
      assert.ok(whList.webhooks.some((w) => w.id === whAdd.webhook.id));
      const whDel = await runCliAsync(env, ["webhook", "remove", whAdd.webhook.id, "--json"]) as { ok: boolean };
      assert.equal(whDel.ok, true);

      const child = spawn(process.execPath, [CLI, "http", String(target.port), "--slug", "cliapp", "--json"], {
        env: { ...process.env, ...env },
        stdio: ["ignore", "pipe", "pipe"],
      });
      const exited = new Promise<number>((res) => child.once("exit", (c) => res(c ?? 0)));
      try {
        const connected = await new Promise<{ event: string; aliasUrl?: string }>((resolvePromise, reject) => {
          let buf = "";
          child.stdout.on("data", (d: Buffer) => {
            buf += d.toString();
            for (const line of buf.split("\n")) {
              try {
                const j = JSON.parse(line) as { event: string; aliasUrl?: string };
                if (j.event === "connected") resolvePromise(j);
              } catch { undefined; }
            }
          });
          setTimeout(() => reject(new Error("cli slug timeout")), 8000).unref?.();
        });
        assert.equal(connected.aliasUrl, `${s.base}/bob/cliapp`);
      } finally {
        child.kill("SIGINT");
        await Promise.race([exited, sleep(1500)]);
      }
    } finally {
      try { chatWs?.close(); } catch { undefined; }
      tun.close();
      await target.close();
    }
  });
});
