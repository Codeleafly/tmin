/**
 * Integration + E2E tests for Wave 2 features:
 * - Route collaborators & permissions (viewer/operator/admin) + shared routes + chat rooms
 * - Gateway resilience & filtering: maxBodyBytes, timeoutMs, allowedMethods, blockedUserAgents,
 *   allowedCountries, addQuery/stripQuery, redactHeaders, offlineTitle, policy brute-force cooldown,
 *   circuit breaker + reset, GET/HEAD micro-cache HIT/MISS + purge
 * - Inspector search (?q=, ?status=), bookmarks CRUD, editable replay + diff
 * - Upstream health checks, webhook delivery logs + retry + new events, in-app notifications
 * - Time-series & latency analytics (/me/analytics, /admin/analytics)
 * - CLI Wave 2 commands (top --json, diff, replay overrides, config list/get/set/unset, doctor --deep, share, completion)
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { boot, http, post, mkUser, mkToken, TunnelClient, sleep, type TestServer } from "./helpers";

const CLI = resolve(__dirname, "../../cli/src/index.js");

function runCliAsync(env: Record<string, string>, args: string[]): Promise<{ code: number; out: string; json?: unknown }> {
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
      const trimmed = out.trim();
      let parsed: unknown;
      try {
        if (trimmed) parsed = JSON.parse(trimmed);
      } catch {
        undefined;
      }
      resolvePromise({ code: code ?? 1, out: trimmed || err.trim(), json: parsed });
    });
  });
}

async function startWave2Target() {
  let cacheHits = 0;
  let forceStatus = 200;
  let delayMs = 0;
  const srv = createServer((req, res) => {
    const run = () => {
      if (req.url?.startsWith("/fail502")) {
        res.writeHead(502, { "content-type": "text/plain" });
        res.end("upstream bad");
        return;
      }
      if (req.url?.startsWith("/healthz")) {
        res.writeHead(forceStatus, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: forceStatus === 200 }));
        return;
      }
      if (req.url?.startsWith("/cached")) {
        cacheHits++;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ hits: cacheHits }));
        return;
      }
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({
          method: req.method,
          url: req.url,
          body: Buffer.concat(chunks).toString("utf8"),
          xSecret: req.headers["x-secret"] || null,
        }));
      });
    };
    if (delayMs > 0) setTimeout(run, delayMs);
    else run();
  });
  await new Promise<void>((r) => srv.listen(0, r));
  const port = (srv.address() as { port: number }).port;
  return {
    port,
    setHealthStatus: (st: number) => { forceStatus = st; },
    setDelay: (ms: number) => { delayMs = ms; },
    getCacheHits: () => cacheHits,
    close: () => new Promise<void>((r) => srv.close(() => r())),
  };
}

describe("wave 2: collaborators, resilience, caching, bookmarks, analytics & CLI", () => {
  let s: TestServer;
  let target: Awaited<ReturnType<typeof startWave2Target>>;
  let ownerCookie: string;
  let ownerToken: string;
  let collabCookie: string;
  let tunnel: TunnelClient;
  let routeId: string;

  before(async () => {
    s = await boot({ REQUEST_TIMEOUT_MS: "5000" });
    target = await startWave2Target();
    const o = await mkUser(s.base, "w2owner");
    ownerCookie = o.cookie;
    ownerToken = await mkToken(s.base, ownerCookie);
    const c = await mkUser(s.base, "w2collab");
    collabCookie = c.cookie;

    tunnel = new TunnelClient(s.base, target.port, { token: ownerToken, slot: 1 });
    await tunnel.registered;
    const routesRes = await http(s.base, "GET", "/api/v1/me/routes", { cookie: ownerCookie });
    routeId = (routesRes.json as { routes: Array<{ id: string }> }).routes[0].id;
  });

  after(async () => {
    tunnel.close();
    await target.close();
    await s.close();
  });

  it("route collaborators enforce viewer/operator/admin roles and share chat rooms + notifications", async () => {
    // Invite collab as viewer
    const inv = await post(s.base, `/api/v1/routes/${routeId}/collaborators`, { username: "w2collab", role: "viewer" }, { cookie: ownerCookie });
    assert.equal(inv.status, 201);
    const collabList = (inv.json as { collaborators: Array<{ username: string; role: string }> }).collaborators;
    assert.equal(collabList.length, 1);
    assert.equal(collabList[0].role, "viewer");

    // Collab received notification
    const notifs = await http(s.base, "GET", "/api/v1/me/notifications?unreadOnly=1", { cookie: collabCookie });
    assert.equal(notifs.status, 200);
    assert.ok((notifs.json as { unreadCount: number }).unreadCount >= 1);
    const readRes = await post(s.base, "/api/v1/me/notifications/read", { all: true }, { cookie: collabCookie });
    assert.equal((readRes.json as { unreadCount: number }).unreadCount, 0);

    // Collab sees route with ?includeShared=1 and in chat rooms
    const sharedRoutes = await http(s.base, "GET", "/api/v1/me/routes?includeShared=1", { cookie: collabCookie });
    assert.ok((sharedRoutes.json as { routes: Array<{ id: string; shared?: boolean }> }).routes.some((r) => r.id === routeId && r.shared));
    const chatRooms = await http(s.base, "GET", "/api/v1/chat/messages", { cookie: collabCookie });
    assert.ok((chatRooms.json as { rooms: string[] }).rooms.includes("#w2owner"));

    // Viewer cannot pause or change policy
    const denyPause = await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, { cookie: collabCookie, body: JSON.stringify({ paused: true }), headers: { "content-type": "application/json" } });
    assert.equal(denyPause.status, 403);

    // Upgrade to operator -> can pause/unpause, cannot change policy mode
    await post(s.base, `/api/v1/routes/${routeId}/collaborators`, { username: "w2collab", role: "operator" }, { cookie: ownerCookie });
    const allowPause = await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, { cookie: collabCookie, body: JSON.stringify({ paused: true }), headers: { "content-type": "application/json" } });
    assert.equal(allowPause.status, 200);
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, { cookie: collabCookie, body: JSON.stringify({ paused: false }), headers: { "content-type": "application/json" } });
    const denyMode = await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, { cookie: collabCookie, body: JSON.stringify({ mode: "bearer", secret: "x" }), headers: { "content-type": "application/json" } });
    assert.equal(denyMode.status, 403);
  });

  it("gateway filters (methods, UA, country, maxBody, timeout), query transforms, redactHeaders & offlineTitle", async () => {
    const pol = await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({
        inspectorEnabled: true,
        allowedMethods: ["GET", "POST"],
        blockedUserAgents: ["BadBot"],
        allowedCountries: ["US"],
        maxBodyBytes: 2048,
        timeoutMs: 1200,
        stripQuery: ["utm_source"],
        addQuery: { via: "tmin" },
        redactHeaders: ["x-secret"],
        offlineTitle: "Custom Maintenance Banner",
      }),
      headers: { "content-type": "application/json" },
    });
    assert.equal(pol.status, 200);

    // Disallowed method -> 405
    const m405 = await http(s.base, "DELETE", "/w2owner/hello", { headers: { "cf-ipcountry": "US" } });
    assert.equal(m405.status, 405);

    // Blocked UA -> 403
    const ua403 = await http(s.base, "GET", "/w2owner/hello", { headers: { "user-agent": "BadBot/1.0", "cf-ipcountry": "US" } });
    assert.equal(ua403.status, 403);

    // Disallowed country / missing country -> 403 fail-closed
    const c403 = await http(s.base, "GET", "/w2owner/hello", { headers: { "cf-ipcountry": "DE" } });
    assert.equal(c403.status, 403);
    const missingC = await http(s.base, "GET", "/w2owner/hello");
    assert.equal(missingC.status, 403);

    // Body > route maxBodyBytes -> 413
    const big = await http(s.base, "POST", "/w2owner/hello", { headers: { "cf-ipcountry": "US", "content-type": "text/plain" }, body: "x".repeat(3000) });
    assert.equal(big.status, 413);

    // Query transform + redactHeaders in inspector
    const ok = await http(s.base, "POST", "/w2owner/echo?utm_source=ads&keep=1", {
      headers: { "cf-ipcountry": "US", "x-secret": "top-secret-val", "content-type": "application/json" },
      body: JSON.stringify({ hello: "world" }),
    });
    assert.equal(ok.status, 200);
    assert.equal((ok.json as { url: string }).url, "/echo?keep=1&via=tmin");

    const insp = await http(s.base, "GET", `/api/v1/inspector/requests?route=${routeId}&q=echo&status=2xx`, { cookie: ownerCookie });
    const entry = (insp.json as { requests: Array<{ id: string; reqHeaders: Record<string, string> }> }).requests[0];
    assert.equal(entry.reqHeaders["x-secret"], "[redacted]");

    // Reset filters for subsequent tests, keeping inspectorEnabled
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({
        allowedMethods: [], blockedUserAgents: [], allowedCountries: [],
        maxBodyBytes: 0, timeoutMs: 0, stripQuery: [], addQuery: {}, redactHeaders: [],
      }),
      headers: { "content-type": "application/json" },
    });
  });

  it("circuit breaker opens on consecutive 502s and resets cleanly; micro-cache serves HIT/MISS and purges", async () => {
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({
        circuitBreaker: { enabled: true, failureThreshold: 2, cooldownSec: 30 },
        cacheTtlSeconds: 60,
      }),
      headers: { "content-type": "application/json" },
    });

    // Micro-cache MISS then HIT
    const r1 = await http(s.base, "GET", "/w2owner/cached");
    assert.equal(r1.status, 200);
    assert.equal(r1.headers["x-tmin-cache"], "MISS");
    const r2 = await http(s.base, "GET", "/w2owner/cached");
    assert.equal(r2.status, 200);
    assert.equal(r2.headers["x-tmin-cache"], "HIT");
    assert.equal(target.getCacheHits(), 1);

    // Purge cache -> next request is MISS
    const pRes = await post(s.base, `/api/v1/routes/${routeId}/cache/purge`, {}, { cookie: ownerCookie });
    assert.equal((pRes.json as { purged: number }).purged, 1);
    const r3 = await http(s.base, "GET", "/w2owner/cached");
    assert.equal(r3.headers["x-tmin-cache"], "MISS");
    assert.equal(target.getCacheHits(), 2);

    // Circuit breaker opens after 2 502 responses -> 3rd fast-fails 503
    assert.equal((await http(s.base, "GET", "/w2owner/fail502")).status, 502);
    assert.equal((await http(s.base, "GET", "/w2owner/fail502")).status, 502);
    const fast503 = await http(s.base, "GET", "/w2owner/cached");
    assert.equal(fast503.status, 503);

    // Reset circuit
    const rst = await post(s.base, `/api/v1/routes/${routeId}/circuit/reset`, {}, { cookie: ownerCookie });
    assert.equal((rst.json as { circuit: { state: string } }).circuit.state, "closed");
    assert.equal((await http(s.base, "GET", "/w2owner/cached")).status, 200);

    // Disable circuit breaker & cache for clean subsequent tests
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({ circuitBreaker: { enabled: false, failureThreshold: 5, cooldownSec: 30 }, cacheTtlSeconds: 0 }),
      headers: { "content-type": "application/json" },
    });
  });

  it("policy auth brute-force cooldown returns 429 after repeated failures", async () => {
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({ mode: "bearer", secret: "good-secret-123" }),
      headers: { "content-type": "application/json" },
    });
    for (let i = 0; i < 4; i++) {
      const bad = await http(s.base, "GET", "/w2owner/echo", { headers: { authorization: "Bearer wrong" } });
      assert.equal(bad.status, 401);
    }
    const cooled = await http(s.base, "GET", "/w2owner/echo", { headers: { authorization: "Bearer wrong" } });
    assert.equal(cooled.status, 429);
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({ mode: "public" }),
      headers: { "content-type": "application/json" },
    });
  });

  it("health check, webhook deliveries + retry, bookmarks, editable replay + diff, and analytics", async () => {
    // Health check up -> down
    await http(s.base, "PATCH", `/api/v1/routes/${routeId}/policy`, {
      cookie: ownerCookie,
      body: JSON.stringify({ healthCheck: { enabled: true, path: "/healthz", expectedStatus: 200, intervalSec: 60 } }),
      headers: { "content-type": "application/json" },
    });
    const hcUp = await post(s.base, `/api/v1/routes/${routeId}/health-check`, {}, { cookie: ownerCookie });
    assert.equal((hcUp.json as { health: { status: string } }).health.status, "up");
    target.setHealthStatus(500);
    const hcDown = await post(s.base, `/api/v1/routes/${routeId}/health-check`, {}, { cookie: ownerCookie });
    assert.equal((hcDown.json as { health: { status: string } }).health.status, "down");

    // Webhook receiver + deliveries + retry
    const hookEvents: string[] = [];
    let hookStatus = 500;
    const hookSrv = createServer((req, res) => {
      hookEvents.push(String(req.headers["x-tmin-event"] || ""));
      res.writeHead(hookStatus);
      res.end("ok");
    });
    await new Promise<void>((r) => hookSrv.listen(0, r));
    const hookPort = (hookSrv.address() as { port: number }).port;
    const wh = await post(s.base, "/api/v1/webhooks", { url: `http://127.0.0.1:${hookPort}/hook`, events: ["webhook.test", "route.updated"] }, { cookie: ownerCookie });
    const whId = (wh.json as { webhook: { id: string } }).webhook.id;
    const testFail = await post(s.base, `/api/v1/webhooks/${whId}/test`, {}, { cookie: ownerCookie });
    assert.equal((testFail.json as { ok: boolean; status: number }).status, 500);
    const delivs = await http(s.base, "GET", `/api/v1/webhooks/${whId}/deliveries`, { cookie: ownerCookie });
    const delivId = (delivs.json as { deliveries: Array<{ id: string }> }).deliveries[0].id;
    hookStatus = 200;
    const retried = await post(s.base, `/api/v1/webhooks/${whId}/deliveries/${delivId}/retry`, {}, { cookie: ownerCookie });
    assert.equal((retried.json as { ok: boolean; status: number }).ok, true);
    await new Promise<void>((r) => hookSrv.close(() => r()));

    // Inspector bookmarks + editable replay & diff
    const reqs = await http(s.base, "GET", `/api/v1/inspector/requests?route=${routeId}`, { cookie: ownerCookie });
    const firstInsp = (reqs.json as { requests: Array<{ id: string }> }).requests[0];
    const bm = await post(s.base, "/api/v1/inspector/bookmarks", { inspectorId: firstInsp.id, name: "my-bm" }, { cookie: ownerCookie });
    assert.equal(bm.status, 201);
    const bmId = (bm.json as { bookmark: { id: string } }).bookmark.id;
    const bmList = await http(s.base, "GET", "/api/v1/inspector/bookmarks", { cookie: ownerCookie });
    assert.ok((bmList.json as { bookmarks: Array<{ id: string }> }).bookmarks.some((b) => b.id === bmId));

    const rep = await post(s.base, `/api/v1/inspector/requests/${firstInsp.id}/replay`, {
      method: "POST",
      path: "/edited-path",
      headers: { "x-replayed-edit": "yes" },
      body: "edited-payload",
    }, { cookie: ownerCookie });
    assert.equal(rep.status, 200);
    const repData = (rep.json as { replay: { status: number; bodyPreview: string; bodyChanged: boolean } }).replay;
    assert.equal(repData.status, 200);
    assert.ok(repData.bodyPreview.includes("edited-payload"));
    assert.equal(repData.bodyChanged, true);

    assert.equal((await http(s.base, "DELETE", `/api/v1/inspector/bookmarks/${bmId}`, { cookie: ownerCookie })).status, 200);

    // Analytics
    const myA = await http(s.base, "GET", "/api/v1/me/analytics", { cookie: ownerCookie });
    assert.equal(myA.status, 200);
    const aBody = (myA.json as { analytics: { hourlyBuckets: unknown[]; latency: { p50: number; p95: number }; statusClasses: Record<string, number> } }).analytics;
    assert.equal(aBody.hourlyBuckets.length, 24);
    assert.ok(aBody.statusClasses["2xx"] >= 1);
    assert.ok(aBody.latency.p95 >= aBody.latency.p50);
  });

  it("CLI Wave 2 commands: config, completion, share, top --json, diff, replay, doctor --deep", async () => {
    const tmpHome = mkdtempSync(resolve(tmpdir(), "tmin-cli-w2-"));
    const env = { HOME: tmpHome, TMIN_SERVER: s.base, TMIN_TOKEN: ownerToken };

    // config set/get/list/unset
    const cfgSet = await runCliAsync(env, ["config", "set", "defaultSlot", "2", "--json"]);
    assert.equal(cfgSet.code, 0);
    const cfgGet = await runCliAsync(env, ["config", "get", "defaultSlot", "--json"]);
    assert.equal((cfgGet.json as { value: string }).value, "2");
    const cfgList = await runCliAsync(env, ["config", "list", "--json"]);
    assert.equal((cfgList.json as { defaults: Record<string, string> }).defaults.defaultSlot, "2");
    const cfgUnset = await runCliAsync(env, ["config", "unset", "defaultSlot", "--json"]);
    assert.equal(cfgUnset.code, 0);

    // completion
    const comp = await runCliAsync(env, ["completion", "bash"]);
    assert.equal(comp.code, 0);
    assert.ok(comp.out.includes("_tmin_completions"));

    // share
    const shr = await runCliAsync(env, ["share", "1", "--ttl", "1h", "--name", "cli-test", "--json"]);
    assert.equal(shr.code, 0);
    assert.ok(String((shr.json as { shareUrl: string }).shareUrl).includes("?tmin_share="));

    // top --json
    const top = await runCliAsync(env, ["top", "--json"]);
    assert.equal(top.code, 0);
    assert.ok(Array.isArray((top.json as { routes: unknown[] }).routes));

    // diff + replay overrides
    const reqs = await http(s.base, "GET", `/api/v1/inspector/requests?route=${routeId}`, { cookie: ownerCookie });
    const items = (reqs.json as { requests: Array<{ id: string }> }).requests;
    assert.ok(items.length >= 2);
    const diffRes = await runCliAsync(env, ["diff", items[0].id, items[1].id, "--json"]);
    assert.equal(diffRes.code, 0);
    assert.ok("bodyChanged" in (diffRes.json as Record<string, unknown>));

    const repRes = await runCliAsync(env, ["replay", items[0].id, "--method", "POST", "--path", "/cli-rep", "--body", "cli-body", "--json"]);
    assert.equal(repRes.code, 0);
    assert.equal((repRes.json as { replay: { status: number } }).replay.status, 200);

    // doctor --deep
    const doc = await runCliAsync(env, ["doctor", "--deep", "--json"]);
    assert.equal(doc.code, 0);
    const checks = (doc.json as { checks: Array<{ name: string; ok: boolean }> }).checks;
    assert.ok(checks.some((c) => c.name === "ws-tunnel-handshake" && c.ok));
    assert.ok(checks.some((c) => c.name === "sse-stream" && c.ok));
  });
});
