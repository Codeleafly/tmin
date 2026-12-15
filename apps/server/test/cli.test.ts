/** Real CLI end-to-end: spawns the actual tmin binary, kills connections, verifies reconnect. */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcessByStdio } from "node:child_process";
import type { Readable } from "node:stream";

type CliChild = ChildProcessByStdio<null, Readable, Readable>;
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as net from "node:net";
import * as http2 from "node:http2";
import { createServer } from "node:http";
import { boot, http, post, mkUser, mkToken, startTarget, sleep, internals, type TestServer } from "./helpers";

const CLI = resolve(__dirname, "../../cli/src/index.js");

interface Connected { event: string; routePath?: string; publicUrl?: string; publicPort?: number; proto?: string; attempt?: number; userCode?: string; user?: string; tokenPrefix?: string; ok?: boolean; currentVersion?: string; latestVersion?: string; updateAvailable?: boolean }

function spawnCli(env: Record<string, string>, args: string[], cwd?: string): { child: CliChild; events: Connected[]; exited: Promise<number>; waitFor: (pred: (e: Connected) => boolean, ms?: number) => Promise<Connected>; stderr: () => string } {
  const child = spawn(process.execPath, [CLI, ...args], {
    env: { ...process.env, ...env },
    cwd,
    stdio: ["ignore", "pipe", "pipe"],
  });
  // Capture the exit eagerly: the CLI can exit before a later `on("exit")` attaches.
  const exited = new Promise<number>((res) => child.once("exit", (code) => res(code ?? -1)));
  const events: Connected[] = [];
  let errBuf = "";
  child.stderr.on("data", (d: Buffer) => {
    errBuf += d.toString();
  });
  let buf = "";
  child.stdout.on("data", (d: Buffer) => {
    buf += d.toString();
    const lines = buf.split("\n");
    buf = lines.pop() || "";
    for (const line of lines) {
      try {
        events.push(JSON.parse(line) as Connected);
      } catch {
        undefined;
      }
    }
  });
  const waitFor = (pred: (e: Connected) => boolean, ms = 15000): Promise<Connected> =>
    new Promise((res, rej) => {
      const started = Date.now();
      const t = setInterval(() => {
        const found = events.find(pred);
        if (found) {
          clearInterval(t);
          res(found);
        } else if (Date.now() - started > ms) {
          clearInterval(t);
          rej(new Error(`CLI event timeout. events=${JSON.stringify(events)} stderr=${errBuf.slice(0, 400)}`));
        }
      }, 100);
    });
  return { child, events, exited, waitFor, stderr: () => errBuf };
}

describe("real CLI against real server", () => {
  let s: TestServer;
  let target: { port: number; close: () => Promise<void> };
  let home: string;
  let child: CliChild | null = null;

  before(async () => {
    s = await boot();
    target = await startTarget();
    home = mkdtempSync(join(tmpdir(), "tmin-cli-home-"));
  });
  after(async () => {
    child?.kill("SIGKILL");
    await target.close();
    await s.close();
  });

  it("connects, serves, survives connection kill, reconnects with SAME URL, exits on SIGINT", async () => {
    const { cookie } = await mkUser(s.base, "zena");
    const token = await mkToken(s.base, cookie);
    const cli = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["http", String(target.port), "--json"]);
    child = cli.child;
    const first = await cli.waitFor((e) => e.event === "connected");
    assert.equal(first.routePath, "/zena");
    assert.equal(first.publicUrl, `http://127.0.0.1:${s.port}/zena`);
    // serves traffic
    assert.equal((await http(s.base, "GET", "/zena/echo")).status, 200);
    // kill the tunnel socket server-side (simulates network drop, no shutdown frame)
    const registry = internals().registry;
    const live = registry.allLive()[0];
    assert.ok(live, "tunnel should be live");
    live.ws.terminate();
    // CLI must reconnect and re-register the SAME route
    const second = await cli.waitFor((e) => e.event === "connected" && cli.events.filter((x) => x.event === "connected").length >= 2, 20000);
    assert.equal(second.routePath, "/zena");
    await sleep(200);
    assert.equal((await http(s.base, "GET", "/zena/echo")).status, 200);
    // clean SIGINT exit
    cli.child.kill("SIGINT");
    const code = await Promise.race([cli.exited, sleep(5000).then(() => -99)]);
    assert.equal(code, 0);
  });

  it("anonymous flow prints expiry and refuses to extend after expiry", async () => {
    const s2 = await boot({ ANONYMOUS_TUNNEL_TTL_SECONDS: "2" });
    try {
      const tgt = await startTarget();
      const cli = spawnCli({ TMIN_SERVER: s2.base, HOME: home }, ["http", String(tgt.port), "--anonymous", "--json"]);
      const connected = await cli.waitFor((e) => e.event === "connected");
      assert.ok(connected.routePath?.startsWith("/a-"));
      assert.equal((await http(s2.base, "GET", `${connected.routePath}/echo`)).status, 200);
      // after TTL the server closes the session (reconnectMs 0) → CLI exits fatally
      const code = await Promise.race([cli.exited, sleep(8000).then(() => -99)]);
      assert.equal(code, 1, `anon CLI should exit(1) after expiry, got ${code}; stderr=${cli.stderr().slice(0, 300)}`);
      assert.equal(cli.events.filter((e) => e.event === "connected").length, 1);
      await tgt.close();
    } finally {
      await s2.close();
    }
  });

  it("device-flow login: browser approval yields a stored bearer token", async () => {
    const { cookie } = await mkUser(s.base, "flowuser");
    const cli = spawnCli({ TMIN_SERVER: s.base, HOME: home }, ["login", "--json", "--no-browser"]);
    const authz = await cli.waitFor((e) => e.event === "device_authorization");
    assert.ok(authz.userCode, "CLI must print the user code");
    const approve = await post(s.base, "/api/v1/auth/device/verify", { user_code: authz.userCode, action: "approve" }, { cookie });
    assert.equal(approve.status, 200, approve.body.toString());
    const logged = await cli.waitFor((e) => e.event === "logged_in", 20000);
    assert.equal(logged.user, "flowuser");
    assert.match(String(logged.tokenPrefix), /^tm_/);
    const code = await cli.exited;
    assert.equal(code, 0, `CLI should exit 0 after login; stderr=${cli.stderr().slice(0, 300)}`);
  });

  it("token login: --token validates the secret against the server", async () => {
    const { cookie } = await mkUser(s.base, "tokenuser");
    const token = await mkToken(s.base, cookie);
    const cli = spawnCli({ TMIN_SERVER: s.base, HOME: home }, ["login", "--token", token, "--json"]);
    const logged = await cli.waitFor((e) => e.event === "logged_in");
    assert.equal(logged.user, "tokenuser");
    const code = await cli.exited;
    assert.equal(code, 0);
  });

  it("doctor passes against a healthy server", async () => {
    const cli = spawnCli({ TMIN_SERVER: s.base, HOME: home }, ["doctor", "--json"]);
    const code = await Promise.race([cli.exited, sleep(15000).then(() => -99)]);
    assert.equal(code, 0, `doctor stderr=${cli.stderr().slice(0, 300)}`);
  });

  it("tmin tcp forwards TCP traffic end-to-end", async () => {
    const sTcp = await boot({ TCP_TUNNEL_ENABLED: "true", TCP_PORT_MIN: "0", TCP_PORT_MAX: "0" });
    const echo = net.createServer((sock) => {
      sock.on("data", (d) => sock.write(Buffer.concat([Buffer.from("cli-tcp:"), d])));
    });
    await new Promise<void>((r) => echo.listen(0, "127.0.0.1", r));
    const localPort = (echo.address() as { port: number }).port;
    let tcpCli: ReturnType<typeof spawnCli> | null = null;
    try {
      const { cookie } = await mkUser(sTcp.base, "clitcp");
      const token = await mkToken(sTcp.base, cookie);
      tcpCli = spawnCli({ TMIN_SERVER: sTcp.base, TMIN_TOKEN: token, HOME: home }, ["tcp", String(localPort), "--json"]);
      const conn = await tcpCli.waitFor((e) => e.event === "connected");
      assert.equal(conn.proto, "tcp");
      assert.ok(conn.publicPort && conn.publicPort > 0);
      const got = await new Promise<string>((resolve, reject) => {
        const c = net.connect({ host: "127.0.0.1", port: conn.publicPort! }, () => c.write("ping"));
        c.on("data", (d) => { c.end(); resolve(d.toString("utf8")); });
        c.on("error", reject);
        setTimeout(() => reject(new Error("cli tcp timeout")), 5000).unref?.();
      });
      assert.equal(got, "cli-tcp:ping");
      tcpCli.child.kill("SIGINT");
      await Promise.race([tcpCli.exited, sleep(4000)]);
    } finally {
      tcpCli?.child.kill("SIGKILL");
      await new Promise<void>((r) => echo.close(() => r()));
      await sTcp.close();
    }
  });

  it("tmin http2 forwards to a local cleartext HTTP/2 (h2c) server", async () => {
    const h2srv = http2.createServer((req, res) => {
      res.writeHead(200, {
        "content-type": "application/json",
        "set-cookie": ["x=1; Path=/", "y=2; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/"],
      });
      res.end(JSON.stringify({ httpVersion: req.httpVersion, url: req.url }));
    });
    await new Promise<void>((r) => h2srv.listen(0, "127.0.0.1", r));
    const h2Port = (h2srv.address() as { port: number }).port;
    let h2Cli: ReturnType<typeof spawnCli> | null = null;
    try {
      const { cookie } = await mkUser(s.base, "h2user");
      const token = await mkToken(s.base, cookie);
      h2Cli = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["http2", String(h2Port), "--json"]);
      const conn = await h2Cli.waitFor((e) => e.event === "connected");
      assert.equal(conn.routePath, "/h2user");
      const r = await http(s.base, "GET", "/h2user/hello");
      assert.equal(r.status, 200);
      assert.equal((r.json as { httpVersion: string; url: string }).httpVersion, "2.0");
      assert.equal((r.json as { url: string }).url, "/hello");
      assert.equal(r.setCookies.length, 2);
      h2Cli.child.kill("SIGINT");
      await Promise.race([h2Cli.exited, sleep(4000)]);
    } finally {
      h2Cli?.child.kill("SIGKILL");
      h2srv.close();
    }
  });

  it("tmin multi and tmin init + up launch multiple slots simultaneously", async () => {
    const { cookie } = await mkUser(s.base, "multiuser");
    const token = await mkToken(s.base, cookie);
    const tgt2 = await startTarget();
    const multi = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["multi", `${target.port},${tgt2.port}`, "--json"]);
    try {
      await multi.waitFor(() => multi.events.filter((e) => e.event === "connected").length >= 2);
      assert.equal((await http(s.base, "GET", "/multiuser/echo")).status, 200);
      assert.equal((await http(s.base, "GET", "/multiuser/2/echo")).status, 200);
      multi.child.kill("SIGINT");
      await Promise.race([multi.exited, sleep(4000)]);
    } finally {
      multi.child.kill("SIGKILL");
      await tgt2.close();
    }

    const workDir = mkdtempSync(join(tmpdir(), "tmin-up-"));
    const init = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["init", "--json"], workDir);
    assert.equal(await init.exited, 0);
    writeFileSync(join(workDir, "tmin.json"), JSON.stringify({
      tunnels: [
        { name: "one", proto: "http", port: target.port, slot: 1 },
        { name: "two", proto: "http", port: target.port, slot: 3 },
      ],
    }));
    const up = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["up", "--json"], workDir);
    try {
      await up.waitFor(() => up.events.filter((e) => e.event === "connected").length >= 2);
      assert.equal((await http(s.base, "GET", "/multiuser/3/echo")).status, 200);
      up.child.kill("SIGINT");
      await Promise.race([up.exited, sleep(4000)]);
    } finally {
      up.child.kill("SIGKILL");
    }
  });

  it("tmin serve serves static files and blocks traversal", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tmin-serve-"));
    mkdirSync(join(dir, "sub"));
    writeFileSync(join(dir, "index.html"), "<h1>hello-serve</h1>");
    writeFileSync(join(dir, "sub", "data.json"), JSON.stringify({ ok: true }));
    const { cookie } = await mkUser(s.base, "serveuser");
    const token = await mkToken(s.base, cookie);
    const srv = spawnCli({ TMIN_SERVER: s.base, TMIN_TOKEN: token, HOME: home }, ["serve", dir, "--json"]);
    try {
      await srv.waitFor((e) => e.event === "connected");
      const r1 = await http(s.base, "GET", "/serveuser/");
      assert.equal(r1.status, 200);
      assert.ok(r1.body.toString().includes("hello-serve"));
      const r2 = await http(s.base, "GET", "/serveuser/sub/data.json");
      assert.equal(r2.status, 200);
      assert.equal((r2.json as { ok: boolean }).ok, true);
      const trav = await http(s.base, "GET", "/serveuser/../../etc/passwd");
      assert.ok([403, 404].includes(trav.status));
      srv.child.kill("SIGINT");
      await Promise.race([srv.exited, sleep(4000)]);
    } finally {
      srv.child.kill("SIGKILL");
    }
  });

  it("tmin update --check --json checks remote version via fetch", async () => {
    const updSrv = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ name: "tmin", version: "9.9.9" }));
    });
    await new Promise<void>((r) => updSrv.listen(0, "127.0.0.1", r));
    const uPort = (updSrv.address() as { port: number }).port;
    try {
      const cli = spawnCli({ TMIN_UPDATE_URL: `http://127.0.0.1:${uPort}/package.json`, HOME: home }, ["update", "--check", "--json"]);
      const code = await cli.exited;
      assert.equal(code, 0);
      assert.equal(cli.events[0]?.latestVersion, "9.9.9");
      assert.equal(cli.events[0]?.updateAvailable, true);
    } finally {
      await new Promise<void>((r) => updSrv.close(() => r()));
    }
  });
});
