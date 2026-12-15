import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateUsername, normalizeUsername } from "../../../packages/shared/src/usernames";
import { parsePublicPath, routePathFor, publicUrlFor, isValidSlug, resolveUserRoute, generateRandomSlug } from "../../../packages/shared/src/routes";
import { isBrowserNavigation, rewriteTunnelLocation, resolveTunnelPrefixFromPath } from "../../../packages/shared/src/tunnelContext";
import { generateTotpSecret, totpCodeForStep, verifyTotpCode } from "../src/auth/totp";
import { totpCounter } from "../../../packages/shared/src/totp";
import { quotaRemaining, quotaExhausted, usagePercent, shouldWarn, formatBytes } from "../../../packages/shared/src/quota";
import { statusFor } from "../../../packages/shared/src/errors";
import { validateClientFrame, validateServerFrame } from "../../../packages/protocol/src/validate";
import { hashPassword, verifyPassword } from "../../../packages/shared/src/passwords";
import { loadConfig } from "../../../packages/shared/src/config";
import { str, port as isPort, email } from "../../../packages/shared/src/validate";
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { migrate, SCHEMA_VERSION, Store } from "../src/db/store";
import { sweepOnce } from "../src/sweeper";
import { renderTemplate, renderOffline, pageFor, webDir } from "../src/web/static";

describe("usernames", () => {
  it("normalizes case", () => {
    assert.equal(normalizeUsername("  MyApp "), "myapp");
  });
  it("accepts valid names", () => {
    for (const n of ["abc", "my-app_2", "a1b2c3", "x".repeat(32)]) {
      const r = validateUsername(n);
      assert.ok(r.ok, n);
    }
  });
  it("rejects short/long/bad/reserved", () => {
    assert.equal(validateUsername("ab").ok, false);
    assert.equal(validateUsername("x".repeat(33)).ok, false);
    assert.equal(validateUsername("-bad").ok, false);
    assert.equal(validateUsername("bad-").ok, false);
    assert.equal(validateUsername("has space").ok, false);
    assert.equal(validateUsername("UPPEROK").ok, true); // case-insensitive accept
    for (const r of ["api", "admin", "dashboard", "docs", "login", "health", "ready", "metrics", "tunnel"]) {
      const v = validateUsername(r);
      assert.equal(v.ok, false, r);
      if (!v.ok) assert.equal(v.code, "USERNAME_RESERVED");
    }
    // anonymous namespace reserved
    assert.equal(validateUsername("a-bob").ok, false);
  });
});

describe("route matching (segment-aware)", () => {
  it("parses base, slots and rest", () => {
    assert.deepEqual(parsePublicPath("/myapp"), { username: "myapp", slot: 1, rest: "/" });
    assert.deepEqual(parsePublicPath("/myapp/2"), { username: "myapp", slot: 2, rest: "/" });
    assert.deepEqual(parsePublicPath("/myapp/10/deep/path"), { username: "myapp", slot: 10, rest: "/deep/path" });
    assert.deepEqual(parsePublicPath("/myapp/"), { username: "myapp", slot: 1, rest: "/" });
    assert.deepEqual(parsePublicPath("/MyApp/2"), { username: "myapp", slot: 2, rest: "/" });
  });
  it("never substring-matches", () => {
    // /myapp2 is its own username, NOT /myapp slot 2
    assert.deepEqual(parsePublicPath("/myapp2"), { username: "myapp2", slot: 1, rest: "/" });
    // /myapp/22 → rest path "/22", not slot 22
    assert.deepEqual(parsePublicPath("/myapp/22"), { username: "myapp", slot: 1, rest: "/22" });
    // /myapp/11 → rest, not a slot (max 10)
    assert.deepEqual(parsePublicPath("/myapp/11"), { username: "myapp", slot: 1, rest: "/11" });
    // /myapp/02 → rest, leading zero is not a slot
    assert.deepEqual(parsePublicPath("/myapp/02"), { username: "myapp", slot: 1, rest: "/02" });
  });
  it("rejects empty/root", () => {
    assert.equal(parsePublicPath("/"), null);
    assert.equal(parsePublicPath(""), null);
  });
  it("builds stable paths", () => {
    assert.equal(routePathFor("MyApp", 1), "/myapp");
    assert.equal(routePathFor("MyApp", 2), "/myapp/2");
    assert.equal(publicUrlFor("https://t.example.com/", "A", 3), "https://t.example.com/a/3");
  });
});

describe("quota math", () => {
  it("computes remaining/exhaustion", () => {
    const s = { uploadUsed: 100, downloadUsed: 50, uploadLimit: 1000, downloadLimit: 40, periodStart: "", periodEnd: "" };
    assert.deepEqual(quotaRemaining(s), { uploadLeft: 900, downloadLeft: 0 });
    assert.equal(quotaExhausted(s), "download");
    assert.equal(quotaExhausted({ ...s, downloadUsed: 0, uploadUsed: 1000 }), "upload");
    assert.equal(quotaExhausted({ ...s, uploadLimit: -1, downloadLimit: -1 }), null);
  });
  it("treats each limit independently (mixed unlimited)", () => {
    const s = { uploadUsed: 10, downloadUsed: 500, uploadLimit: -1, downloadLimit: 1000, periodStart: "", periodEnd: "" };
    assert.deepEqual(quotaRemaining(s), { uploadLeft: Number.MAX_SAFE_INTEGER, downloadLeft: 500 });
    const t = { uploadUsed: 10, downloadUsed: 500, uploadLimit: 1000, downloadLimit: 0, periodStart: "", periodEnd: "" };
    assert.deepEqual(quotaRemaining(t), { uploadLeft: 990, downloadLeft: Number.MAX_SAFE_INTEGER });
    assert.equal(quotaExhausted({ ...s, downloadUsed: 1000 }), "download");
    assert.equal(quotaExhausted({ ...t, uploadUsed: 1000 }), "upload");
  });
  it("warn thresholds + formatting", () => {
    assert.equal(shouldWarn(800, 1000, 80), true);
    assert.equal(shouldWarn(799, 1000, 80), false);
    assert.equal(usagePercent(500, 1000), 50);
    assert.equal(formatBytes(1073741824), "1.0 GB");
  });
});

describe("error codes map to status", () => {
  it("stable mapping", () => {
    assert.equal(statusFor("TUNNEL_LIMIT_REACHED"), 429);
    assert.equal(statusFor("ANON_EXPIRED"), 410);
    assert.equal(statusFor("NOT_AUTHENTICATED"), 401);
    assert.equal(statusFor("ROUTE_OFFLINE"), 502);
  });
});

describe("protocol validation", () => {
  it("accepts good client frames", () => {
    assert.equal(validateClientFrame({ type: "hello", protocolVersion: 1, auth: { mode: "anonymous" } }), null);
    assert.equal(validateClientFrame({ type: "register", slot: 10, localPort: 3000 }), null);
    assert.equal(validateClientFrame({ type: "register_tcp", localPort: 5432 }), null);
    assert.equal(validateClientFrame({ type: "tcp_opened", connId: "tcpc_1" }), null);
    assert.equal(validateClientFrame({ type: "tcp_data", connId: "tcpc_1", data: "aGVsbG8=" }), null);
    assert.equal(validateClientFrame({ type: "tcp_close", connId: "tcpc_1" }), null);
    assert.equal(validateClientFrame({ type: "response_head", requestId: "req_x", status: 200, headers: {}, setCookies: ["a=1; Path=/", "b=2; Path=/"] }), null);
  });
  it("rejects bad/oversized/malformed frames", () => {
    assert.ok(validateClientFrame({ type: "register", slot: 11, localPort: 3000 }));
    assert.ok(validateClientFrame({ type: "register", slot: 0, localPort: 3000 }));
    assert.ok(validateClientFrame({ type: "register", slot: 1, localPort: 99999 }));
    assert.ok(validateClientFrame({ type: "register_tcp", localPort: 0 }));
    assert.ok(validateClientFrame({ type: "tcp_data", connId: "c1", data: "!!bad!!" }));
    assert.ok(validateClientFrame({ type: "response_chunk", requestId: "x", data: "!!not-b64!!" }));
    assert.ok(validateClientFrame({ type: "response_chunk", requestId: "x", data: "A".repeat(200 * 1024) }));
    assert.ok(validateClientFrame({ type: "nope" }));
    assert.ok(validateClientFrame("string"));
    assert.ok(validateClientFrame({ type: "response_head", requestId: "x", status: 99, headers: {} }));
    assert.ok(validateClientFrame({ type: "response_head", requestId: "x", status: 200, headers: {}, setCookies: ["bad", 123] }));
  });
  it("validates server frames", () => {
    assert.equal(validateServerFrame({ type: "request_head", requestId: "a", method: "GET", path: "/", headers: {} }), null);
    assert.ok(validateServerFrame({ type: "request_head", requestId: "a", method: "BREW", path: "/", headers: {} }));
    assert.equal(validateServerFrame({ type: "registered_tcp", tunnelId: "t1", publicPort: 10000, publicHost: "localhost", publicUrl: "tcp://localhost:10000" }), null);
    assert.equal(validateServerFrame({ type: "tcp_open", connId: "c1", remoteIp: "127.0.0.1" }), null);
    assert.equal(validateServerFrame({ type: "tcp_data", connId: "c1", data: "aGVsbG8=" }), null);
    assert.equal(validateServerFrame({ type: "tcp_close", connId: "c1" }), null);
  });
  it("rejects non-finite heartbeat timestamps", () => {
    assert.equal(validateClientFrame({ type: "heartbeat", at: Date.now() }), null);
    assert.ok(validateClientFrame({ type: "heartbeat", at: NaN }));
    assert.ok(validateClientFrame({ type: "heartbeat", at: Infinity }));
    assert.ok(validateClientFrame({ type: "heartbeat" }));
  });
});

describe("static web UI", () => {
  const dir = webDir();
  it("web directory resolves with all pages", () => {
    assert.ok(dir, "web/ directory must be resolvable from the built server");
    for (const [route, file] of [
      ["/", "index.html"],
      ["/login", "login.html"],
      ["/register", "register.html"],
      ["/dashboard", "dashboard.html"],
      ["/admin", "admin.html"],
      ["/docs", "docs.html"],
      ["/device", "device.html"],
      ["/pending", "pending.html"],
      ["/chat", "chat.html"],
    ] as Array<[string, string]>) {
      assert.equal(pageFor(route), file, route);
      assert.ok(existsSync(join(dir!, file)), `${file} must exist`);
    }
    assert.equal(pageFor("/nope"), null);
    assert.ok(existsSync(join(dir!, "offline.html")), "offline.html must exist (gateway 502 page)");
  });

  it("pages are mobile-responsive, CDN-styled and reference existing assets", () => {
    for (const file of ["index.html", "login.html", "register.html", "pending.html", "dashboard.html", "admin.html", "docs.html", "device.html", "chat.html", "offline.html"]) {
      const html = readFileSync(join(dir!, file), "utf8");
      assert.ok(html.includes('name="viewport"'), `${file}: missing viewport meta`);
      assert.ok(html.includes("cdn.tailwindcss.com"), `${file}: Tailwind CDN missing`);
      for (const m of html.matchAll(/<script src="(\/assets\/[^"]+)"/g)) {
        const asset = m[1].slice("/assets/".length);
        assert.ok(existsSync(join(dir!, "assets", asset)), `${file}: missing asset ${m[1]}`);
      }
      for (const m of html.matchAll(/<link[^>]+href="(\/assets\/[^"]+)"/g)) {
        const asset = m[1].slice("/assets/".length);
        assert.ok(existsSync(join(dir!, "assets", asset)), `${file}: missing asset ${m[1]}`);
      }
    }
  });

  it("inline and asset scripts parse as valid JavaScript", () => {
    const files = ["app.js", "login.js", "register.js", "pending.js", "dashboard.js", "admin.js", "device.js", "chat.js", "palette.js", "qr.js", "analytics.js", "wave2.js"];
    for (const f of files) {
      const src = readFileSync(join(dir!, "assets", f), "utf8");
      assert.doesNotThrow(() => new Function(src), `${f}: syntax error`);
    }
    for (const f of ["index.html", "login.html", "register.html", "pending.html", "dashboard.html", "admin.html", "device.html", "chat.html", "docs.html"]) {
      const html = readFileSync(join(dir!, f), "utf8");
      for (const s of [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1])) {
        assert.doesNotThrow(() => new Function(s), `${f}: inline script syntax error`);
      }
    }
  });

  it("template placeholders render with server values", () => {
    const cfg = loadConfig();
    const out = renderTemplate("<i>{{baseUrl}}|{{anonTtlSeconds}}|{{anonTtlMinutes}}|{{version}}</i>", cfg);
    assert.ok(!out.includes("{{"), "all placeholders must be replaced");
    assert.ok(out.includes(cfg.publicBaseUrl.replace(/\/$/, "")));
    const docsOut = renderTemplate(readFileSync(join(dir!, "docs.html"), "utf8"), cfg);
    assert.ok(!docsOut.includes("{{"), "docs.html must not have unreplaced placeholders");
    assert.ok(docsOut.includes('id="admin"') && docsOut.includes('id="trouble"'), "docs.html must preserve linked anchors");
  });

  it("offline page renders from web/ and escapes the route path", () => {
    const raw = readFileSync(join(dir!, "offline.html"), "utf8");
    assert.ok(raw.includes("{{routePath}}"), "offline.html must carry the routePath placeholder");
    const out = renderOffline(raw, loadConfig(), `/x-<script>alert("pwn")</script>`);
    assert.ok(!out.includes("<script>alert"), "route path must be HTML-escaped");
    assert.ok(out.includes("&lt;script&gt;"));
    assert.ok(out.includes("offline"), "offline page must say so");
    assert.ok(!out.includes("{{"), "all placeholders must be replaced");
  });

  it("wired pages: login/register/device/dashboard scripts exist", () => {
    const index = readFileSync(join(dir!, "index.html"), "utf8");
    assert.ok(index.includes('href="/login"'), "landing must link to login");
    assert.ok(index.includes('href="/register"'), "landing must link to register");
    const login = readFileSync(join(dir!, "login.html"), "utf8");
    assert.ok(login.includes("ADMIN_PASSWORD"), "login page must document admin bootstrap");
    const device = readFileSync(join(dir!, "device.html"), "utf8");
    assert.ok(device.includes("device_code") || device.includes("/device"), "device page wired");
  });
});

describe("db migrations", () => {
  it("v3/v4 databases upgrade to v7 with deviceAuths, inspector, webhooks, bookmarks, deliveries, notifications", () => {
    const v3 = {
      schemaVersion: 3,
      users: [], sessions: [], tokens: [], routes: [], anonSessions: [], usage: [],
      resets: [], audit: [], requestLogs: [], tunnels: [], settings: { maintenanceMode: false },
    };
    const db = migrate(v3 as unknown as Record<string, unknown>);
    assert.equal(db.schemaVersion, SCHEMA_VERSION);
    assert.deepEqual(db.deviceAuths, []);
    assert.deepEqual(db.inspector, []);
    assert.deepEqual(db.webhooks, []);
    assert.deepEqual(db.bookmarks, []);
    assert.deepEqual(db.webhookDeliveries, []);
    assert.deepEqual(db.notifications, []);
  });
  it("brand new databases carry deviceAuths", () => {
    const db = migrate({});
    assert.deepEqual(db.deviceAuths, []);
    assert.deepEqual(db.chatMessages, []);
    assert.deepEqual(db.bookmarks, []);
    assert.deepEqual(db.webhookDeliveries, []);
    assert.deepEqual(db.notifications, []);
    assert.equal(db.settings.announcement, null);
  });
});

describe("slugs, tunnel context & TOTP", () => {
  it("validates slugs and resolves segment-aware slug routes", () => {
    assert.equal(isValidSlug("myapp"), true);
    assert.equal(isValidSlug("r-ab12cd"), true);
    assert.equal(isValidSlug("2"), false);
    assert.equal(isValidSlug("a"), false);
    assert.equal(isValidSlug("-bad"), false);
    const rSlug = generateRandomSlug();
    assert.equal(isValidSlug(rSlug), true);

    const routes = [{ slot: 1, slug: null }, { slot: 2, slug: "myapp" }];
    const hit = resolveUserRoute("/alice/myapp/admin", routes);
    assert.equal(hit?.slot, 2);
    assert.equal(hit?.rest, "/admin");
    assert.equal(hit?.matchedBySlug, true);
    const miss = resolveUserRoute("/alice/myapp2/admin", routes);
    assert.equal(miss?.slot, 1);
    assert.equal(miss?.rest, "/myapp2/admin");
    assert.equal(miss?.matchedBySlug, false);
  });

  it("handles browser navigation location rewrite and tunnel referer resolution", () => {
    assert.equal(isBrowserNavigation("text/html,application/xhtml+xml", undefined), true);
    assert.equal(isBrowserNavigation("*/*", undefined), false);
    assert.equal(rewriteTunnelLocation("/admin", "/alice"), "/alice/admin");
    assert.equal(rewriteTunnelLocation("/alice/admin", "/alice"), "/alice/admin");
    assert.equal(rewriteTunnelLocation("https://other.test/x", "/alice"), "https://other.test/x");
    const sys = new Set(["admin", "dashboard", "login", "chat"]);
    assert.equal(resolveTunnelPrefixFromPath("/alice/page", [{ usernameLower: "alice", slot: 1 }], [], sys), "/alice");
    assert.equal(resolveTunnelPrefixFromPath("/admin", [{ usernameLower: "alice", slot: 1 }], [], sys), null);
    assert.equal(resolveTunnelPrefixFromPath("/a-1234/page", [], ["a-1234"], sys), "/a-1234");
  });

  it("generates and verifies RFC 6238 TOTP codes", () => {
    const secret = generateTotpSecret();
    assert.ok(secret.length >= 16);
    const now = Date.now();
    const code = totpCodeForStep(secret, totpCounter(now, 30));
    assert.match(code, /^\d{6}$/);
    assert.equal(verifyTotpCode(secret, code, now), true);
    assert.equal(verifyTotpCode(secret, "000000", now), code === "000000");
  });
});

describe("passwords (scrypt)", () => {
  it("hash + verify roundtrip", async () => {
    const h = await hashPassword("Password1!");
    assert.ok(h.startsWith("scrypt$v1$"));
    assert.equal(await verifyPassword("Password1!", h), true);
    assert.equal(await verifyPassword("wrong", h), false);
    assert.equal(await verifyPassword("x", "garbage"), false);
  });
  it("rejects short passwords", async () => {
    await assert.rejects(() => hashPassword("short"));
  });
});

describe("config validation", () => {
  it("rejects bad production secrets", () => {
    const old = { ...process.env };
    process.env.NODE_ENV = "production";
    process.env.SESSION_SECRET = "short";
    assert.throws(() => loadConfig(), /SESSION_SECRET/);
    process.env = old;
  });
  it("rejects out-of-range TTL", () => {
    const old = { ...process.env };
    process.env.ANONYMOUS_TUNNEL_TTL_SECONDS = "99999";
    assert.throws(() => loadConfig(), /TTL/);
    process.env = old;
  });
  it("binds all interfaces by default and honors HOST", () => {
    const old = { ...process.env };
    delete process.env.HOST;
    assert.equal(loadConfig().host, "0.0.0.0");
    process.env.HOST = "127.0.0.1";
    assert.equal(loadConfig().host, "127.0.0.1");
    process.env = old;
  });
  it("derives the public URL from platform domains only when unset", () => {
    const old = { ...process.env };
    delete process.env.PUBLIC_DOMAIN;
    delete process.env.PUBLIC_BASE_URL;
    process.env.REPLIT_DOMAINS = "first.example.net, second.example.net";
    let c = loadConfig();
    assert.equal(c.publicDomain, "first.example.net");
    assert.equal(c.publicBaseUrl, "https://first.example.net");
    delete process.env.REPLIT_DOMAINS;
    process.env.REPLIT_DEV_DOMAIN = "dev.example.org";
    c = loadConfig();
    assert.equal(c.publicBaseUrl, "https://dev.example.org");
    process.env.PUBLIC_BASE_URL = "https://explicit.example.com";
    assert.equal(loadConfig().publicBaseUrl, "https://explicit.example.com");
    process.env = old;
  });
});

describe("validators", () => {
  it("port/email", () => {
    assert.equal(isPort(3000), true);
    assert.equal(isPort(0), false);
    assert.equal(email("a@b.com"), true);
    assert.equal(email("nope"), false);
    assert.equal(str("x"), true);
  });
});

describe("worker TminHub DO", () => {
  it("routes /api/v1/* endpoints, auth, routes, and tunnel Referer /admin redirects", async () => {
    const { TminHub } = await import("../../worker/src/index");
    const kv = new Map<string, string>();
    const stubState = {
      storage: {
        sql: {
          exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]) {
            if (query.startsWith("SELECT v FROM tmin_state")) {
              const v = kv.get("db");
              return { toArray: () => (v ? ([{ v }] as T[]) : []), one: () => ({} as T), rowsRead: 1, rowsWritten: 0 };
            }
            if (query.startsWith("INSERT OR REPLACE INTO tmin_state")) {
              kv.set("db", String(bindings[0] ?? ""));
            }
            return { toArray: () => [] as T[], one: () => ({} as T), rowsRead: 0, rowsWritten: 1 };
          },
        },
        transactionSync<T>(fn: () => T) { return fn(); },
        async setAlarm() {},
        async getAlarm() { return null; },
      },
      async blockConcurrencyWhile<T>(fn: () => Promise<T>) { return fn(); },
      waitUntil() {},
    };
    const env = {
      TMIN_HUB: { idFromName: () => "g", get: () => ({ fetch: async () => new Response("ok") }) },
      ASSETS: { fetch: async () => new Response("<html>asset</html>", { status: 200 }) },
      NODE_ENV: "development",
      ADMIN_USERNAME: "admin",
      ADMIN_PASSWORD: "WorkerAdminPass1!",
      ADMIN_EMAIL: "admin@example.com",
      REQUIRE_APPROVAL: "true",
      SESSION_SECRET: "worker-test-secret-0123456789-abcdef",
    };
    const hub = new TminHub(stubState, env);

    const hRes = await hub.fetch(new Request("https://w.example/health"));
    assert.equal(hRes.status, 200);
    const hJson = (await hRes.json()) as { ok: boolean; service: string };
    assert.equal(hJson.ok, true);
    assert.equal(hJson.service, "tmin-worker");

    const annRes = await hub.fetch(new Request("https://w.example/api/v1/announcement"));
    assert.equal(annRes.status, 200);
    const annJson = (await annRes.json()) as { announcement: unknown };
    assert.equal(annJson.announcement, null);

    const regRes = await hub.fetch(new Request("https://w.example/api/v1/auth/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: "wuser", email: "wuser@example.com", password: "Password1!" }),
    }));
    assert.equal(regRes.status, 201);
    const regCookie = (regRes.headers.get("set-cookie") || "").split(";")[0];
    const regBody = (await regRes.json()) as { user: { id: string; status: string } };
    assert.equal(regBody.user.status, "pending");

    const meRes = await hub.fetch(new Request("https://w.example/api/v1/me", { headers: { cookie: regCookie } }));
    assert.equal(meRes.status, 200);

    const admLogin = await hub.fetch(new Request("https://w.example/api/v1/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ login: "admin", password: "WorkerAdminPass1!" }),
    }));
    assert.equal(admLogin.status, 200);
    const admCookie = (admLogin.headers.get("set-cookie") || "").split(";")[0];

    const appRes = await hub.fetch(new Request(`https://w.example/api/v1/admin/users/${regBody.user.id}/status`, {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie: admCookie },
      body: JSON.stringify({ status: "active" }),
    }));
    assert.equal(appRes.status, 200);

    const rteRes = await hub.fetch(new Request("https://w.example/api/v1/routes", {
      method: "POST",
      headers: { "content-type": "application/json", cookie: regCookie },
      body: JSON.stringify({ slot: 1, slug: "myapp" }),
    }));
    assert.equal(rteRes.status, 201);

    const refNav = await hub.fetch(new Request("https://w.example/admin", {
      headers: { referer: "https://w.example/wuser/myapp/" },
    }));
    assert.equal(refNav.status, 307);
    assert.equal(refNav.headers.get("location"), "/wuser/myapp/admin");
  });

  it("prunes expired/stale transient records older than 7 days via store.pruneRetention() and DO alarm()", async () => {
    const { TminHub } = await import("../../worker/src/index");
    const kv = new Map<string, string>();
    let scheduledAlarm: number | null = null;
    const stubState = {
      storage: {
        sql: {
          exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]) {
            if (query.startsWith("SELECT v FROM tmin_state")) {
              const v = kv.get("db");
              return { toArray: () => (v ? ([{ v }] as T[]) : []), one: () => ({} as T), rowsRead: 1, rowsWritten: 0 };
            }
            if (query.startsWith("INSERT OR REPLACE INTO tmin_state")) {
              kv.set("db", String(bindings[0] ?? ""));
            }
            return { toArray: () => [] as T[], one: () => ({} as T), rowsRead: 0, rowsWritten: 1 };
          },
        },
        transactionSync<T>(fn: () => T) { return fn(); },
        async setAlarm(ms: number) { scheduledAlarm = ms; },
        async getAlarm() { return scheduledAlarm; },
      },
      async blockConcurrencyWhile<T>(fn: () => Promise<T>) { return fn(); },
      waitUntil() {},
    };
    const env = {
      TMIN_HUB: { idFromName: () => "g", get: () => ({ fetch: async () => new Response("ok") }) },
      ASSETS: { fetch: async () => new Response("<html>asset</html>", { status: 200 }) },
      NODE_ENV: "development",
      SESSION_SECRET: "worker-test-secret-0123456789-abcdef",
    };
    const hub = new TminHub(stubState, env);
    await hub.fetch(new Request("https://w.example/health"));
    assert.ok(scheduledAlarm !== null, "ensureReady should schedule DO alarm");

    const now = Date.now();
    const old8d = now - 8 * 86400_000;
    const recent2d = now - 2 * 86400_000;
    const oldDay = new Date(old8d).toISOString().slice(0, 10);
    const recentDay = new Date(recent2d).toISOString().slice(0, 10);

    const rawDb = JSON.parse(kv.get("db")!) as Record<string, unknown[]>;
    rawDb.users.push({ id: "u1", username: "keepme", usernameLower: "keepme", email: "k@e.com", passwordHash: "x", role: "user", status: "active", uploadLimit: 0, downloadLimit: 0, maxTunnels: 0, createdAt: old8d, updatedAt: old8d });
    rawDb.routes.push({ id: "r1", userId: "u1", usernameLower: "keepme", slot: 1, createdAt: old8d });
    rawDb.bookmarks.push({ id: "b1", userId: "u1", routeId: "r1", name: "bm", method: "GET", path: "/", headers: {}, body: "", createdAt: old8d });
    rawDb.anonSessions.push(
      { id: "anon_old", pathToken: "a-old", tunnelId: null, ipHash: "h", resumeHash: null, createdAt: old8d, expiresAt: old8d, status: "expired" },
      { id: "anon_new", pathToken: "a-new", tunnelId: null, ipHash: "h", resumeHash: null, createdAt: recent2d, expiresAt: now + 600_000, status: "active" },
    );
    rawDb.tunnels.push(
      { id: "tun_old", userId: "u1", routeId: "r1", routePath: "/keepme", slot: 1, label: "app", anon: false, anonSessionId: null, status: "closed", connectedAt: old8d, lastSeenAt: old8d, closedAt: old8d, upBytes: 0, downBytes: 0 },
      { id: "tun_recent", userId: "u1", routeId: "r1", routePath: "/keepme", slot: 1, label: "app", anon: false, anonSessionId: null, status: "closed", connectedAt: recent2d, lastSeenAt: recent2d, closedAt: recent2d, upBytes: 0, downBytes: 0 },
    );
    rawDb.tokens.push(
      { id: "tok_exp", userId: "u1", name: "exp", prefix: "tm_1", tokenHash: "h1", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: old8d, revokedAt: null },
      { id: "tok_rev", userId: "u1", name: "rev", prefix: "tm_2", tokenHash: "h2", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: null, revokedAt: old8d },
      { id: "tok_act", userId: "u1", name: "act", prefix: "tm_3", tokenHash: "h3", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: null, revokedAt: null },
    );
    rawDb.usage.push(
      { userId: "u1", day: oldDay, up: 100, down: 100, updatedAt: old8d },
      { userId: "u1", day: recentDay, up: 200, down: 200, updatedAt: recent2d },
    );
    rawDb.requestLogs.push(
      { id: "rl_old", requestId: "rq1", tunnelId: "tun_old", routeId: "r1", method: "GET", path: "/", status: 200, ms: 5, upBytes: 0, downBytes: 0, at: old8d },
      { id: "rl_new", requestId: "rq2", tunnelId: "tun_recent", routeId: "r1", method: "GET", path: "/", status: 200, ms: 5, upBytes: 0, downBytes: 0, at: recent2d },
    );
    rawDb.inspector.push(
      { id: "ins_old", requestId: "rq1", tunnelId: "tun_old", routeId: "r1", userId: "u1", method: "GET", path: "/", status: 200, ms: 5, clientIp: "1.2.3.4", reqHeaders: {}, resHeaders: {}, reqPreview: "", resPreview: "", upBytes: 0, downBytes: 0, replayable: false, at: old8d },
      { id: "ins_pin", requestId: "rq2", tunnelId: "tun_old", routeId: "r1", userId: "u1", method: "GET", path: "/pin", status: 200, ms: 5, clientIp: "1.2.3.4", reqHeaders: {}, resHeaders: {}, reqPreview: "", resPreview: "", upBytes: 0, downBytes: 0, replayable: false, at: old8d, pinned: true },
      { id: "ins_new", requestId: "rq3", tunnelId: "tun_recent", routeId: "r1", userId: "u1", method: "GET", path: "/new", status: 200, ms: 5, clientIp: "1.2.3.4", reqHeaders: {}, resHeaders: {}, reqPreview: "", resPreview: "", upBytes: 0, downBytes: 0, replayable: false, at: recent2d },
    );
    rawDb.notifications.push(
      { id: "n_old", userId: "u1", type: "info", title: "old", message: "b", read: false, createdAt: old8d },
      { id: "n_new", userId: "u1", type: "info", title: "new", message: "b", read: false, createdAt: recent2d },
    );
    rawDb.webhookDeliveries.push(
      { id: "wd_old", webhookId: "w1", userId: "u1", event: "test", payload: {}, status: 200, latencyMs: 10, error: null, at: old8d },
      { id: "wd_new", webhookId: "w1", userId: "u1", event: "test", payload: {}, status: 200, latencyMs: 10, error: null, at: recent2d },
    );
    rawDb.chatMessages.push(
      { id: "c_old", room: "general", userId: "u1", username: "keepme", role: "user", text: "old", at: old8d },
      { id: "c_new", room: "general", userId: "u1", username: "keepme", role: "user", text: "new", at: recent2d },
    );
    kv.set("db", JSON.stringify(rawDb));

    // Reload WorkerHub fresh from SQLite and trigger DO alarm()
    const hub2 = new TminHub(stubState, env);
    scheduledAlarm = null;
    await hub2.alarm();
    assert.ok(scheduledAlarm !== null, "alarm() should reschedule next alarm");

    const after = JSON.parse(kv.get("db")!) as Record<string, Array<Record<string, unknown>>>;
    assert.equal(after.users.length, 1);
    assert.equal(after.routes.length, 1);
    assert.equal(after.bookmarks.length, 1);
    assert.deepEqual(after.anonSessions.map((x) => x.id), ["anon_new"]);
    assert.deepEqual(after.tunnels.map((x) => x.id), ["tun_recent"]);
    assert.deepEqual(after.tokens.map((x) => x.id), ["tok_act"]);
    assert.deepEqual(after.usage.map((x) => x.day), [recentDay]);
    assert.deepEqual(after.requestLogs.map((x) => x.id), ["rl_new"]);
    assert.deepEqual(after.inspector.map((x) => x.id), ["ins_pin", "ins_new"]);
    assert.deepEqual(after.notifications.map((x) => x.id), ["n_new"]);
    assert.deepEqual(after.webhookDeliveries.map((x) => x.id), ["wd_new"]);
    assert.deepEqual(after.chatMessages.map((x) => x.id), ["c_new"]);
  });

  it("Node sweepOnce() prunes >7d expired/stale transient records while keeping active & pinned items", () => {
    const cfg = loadConfig();
    const db = migrate({});
    const now = Date.now();
    const old8d = now - 8 * 86400_000;
    const recent2d = now - 2 * 86400_000;
    const oldDay = new Date(old8d).toISOString().slice(0, 10);
    const recentDay = new Date(recent2d).toISOString().slice(0, 10);

    db.users.push({ id: "u1", username: "alice", usernameLower: "alice", email: "a@e.com", passwordHash: "x", role: "user", status: "active", uploadLimit: 0, downloadLimit: 0, maxTunnels: 0, createdAt: old8d, updatedAt: old8d });
    db.routes.push({ id: "r1", userId: "u1", usernameLower: "alice", slot: 1, createdAt: old8d });
    db.bookmarks.push({ id: "b1", userId: "u1", routeId: "r1", name: "bm", method: "GET", path: "/", headers: {}, body: "", createdAt: old8d });
    db.anonSessions.push(
      { id: "a_old", pathToken: "a-old", tunnelId: null, ipHash: "h", createdAt: old8d, expiresAt: old8d, status: "expired" },
      { id: "a_act", pathToken: "a-act", tunnelId: null, ipHash: "h", createdAt: recent2d, expiresAt: now + 60_000, status: "active" },
    );
    db.tunnels.push(
      { id: "t_old", userId: "u1", routeId: "r1", routePath: "/alice", slot: 1, label: "app", anon: false, anonSessionId: null, status: "closed", connectedAt: old8d, lastSeenAt: old8d, closedAt: old8d, upBytes: 0, downBytes: 0 },
      { id: "t_new", userId: "u1", routeId: "r1", routePath: "/alice", slot: 1, label: "app", anon: false, anonSessionId: null, status: "closed", connectedAt: recent2d, lastSeenAt: recent2d, closedAt: recent2d, upBytes: 0, downBytes: 0 },
    );
    db.tokens.push(
      { id: "tk_old", userId: "u1", name: "exp", prefix: "tm_1", tokenHash: "h1", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: old8d, revokedAt: null },
      { id: "tk_rev", userId: "u1", name: "rev", prefix: "tm_2", tokenHash: "h2", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: null, revokedAt: old8d },
      { id: "tk_act", userId: "u1", name: "act", prefix: "tm_3", tokenHash: "h3", scopes: ["tunnel"], createdAt: old8d, lastUsedAt: null, expiresAt: null, revokedAt: null },
    );
    db.usage.push(
      { userId: "u1", day: oldDay, up: 10, down: 10, updatedAt: old8d },
      { userId: "u1", day: recentDay, up: 20, down: 20, updatedAt: recent2d },
    );
    db.requestLogs.push(
      { id: "rl_old", requestId: "rq1", tunnelId: "t_old", routeId: "r1", method: "GET", path: "/", status: 200, ms: 2, upBytes: 0, downBytes: 0, at: old8d },
      { id: "rl_new", requestId: "rq2", tunnelId: "t_new", routeId: "r1", method: "GET", path: "/", status: 200, ms: 2, upBytes: 0, downBytes: 0, at: recent2d },
    );
    db.inspector.push(
      { id: "in_old", requestId: "rq1", tunnelId: "t_old", routeId: "r1", userId: "u1", method: "GET", path: "/", status: 200, ms: 2, clientIp: "1.2.3.4", reqHeaders: {}, resHeaders: {}, reqPreview: "", resPreview: "", upBytes: 0, downBytes: 0, replayable: false, at: old8d },
      { id: "in_pin", requestId: "rq2", tunnelId: "t_old", routeId: "r1", userId: "u1", method: "GET", path: "/p", status: 200, ms: 2, clientIp: "1.2.3.4", reqHeaders: {}, resHeaders: {}, reqPreview: "", resPreview: "", upBytes: 0, downBytes: 0, replayable: false, at: old8d, pinned: true },
    );
    db.notifications.push(
      { id: "n_old", userId: "u1", type: "info", title: "o", message: "o", read: false, createdAt: old8d },
      { id: "n_new", userId: "u1", type: "info", title: "n", message: "n", read: false, createdAt: recent2d },
    );
    db.webhookDeliveries.push(
      { id: "wd_old", webhookId: "w1", userId: "u1", event: "test", payload: {}, status: 200, latencyMs: 5, error: null, at: old8d },
      { id: "wd_new", webhookId: "w1", userId: "u1", event: "test", payload: {}, status: 200, latencyMs: 5, error: null, at: recent2d },
    );
    db.chatMessages.push(
      { id: "c_old", room: "general", userId: "u1", username: "alice", role: "user", text: "old", at: old8d },
      { id: "c_new", room: "general", userId: "u1", username: "alice", role: "user", text: "new", at: recent2d },
    );

    const store = new Store(db, "/tmp/tmin-unit-retention-unused.json");
    sweepOnce(store, cfg, now);

    assert.equal(db.users.length, 1);
    assert.equal(db.routes.length, 1);
    assert.equal(db.bookmarks.length, 1);
    assert.deepEqual(db.anonSessions.map((x) => x.id), ["a_act"]);
    assert.deepEqual(db.tunnels.map((x) => x.id), ["t_new"]);
    assert.deepEqual(db.tokens.map((x) => x.id), ["tk_act"]);
    assert.deepEqual(db.usage.map((x) => x.day), [recentDay]);
    assert.deepEqual(db.requestLogs.map((x) => x.id), ["rl_new"]);
    assert.deepEqual(db.inspector.map((x) => x.id), ["in_pin"]);
    assert.deepEqual(db.notifications.map((x) => x.id), ["n_new"]);
    assert.deepEqual(db.webhookDeliveries.map((x) => x.id), ["wd_new"]);
    assert.deepEqual(db.chatMessages.map((x) => x.id), ["c_new"]);
  });
});
