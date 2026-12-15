#!/usr/bin/env node
/** tmin CLI — cross-platform, zero deps beyond ws. */
import * as dns from "node:dns";
import * as net from "node:net";
import { loadConfig, saveConfig, readRuntime, removeRuntime, type CliConfig } from "./config";
import { api, explain, type ApiError } from "./api";
import { runHttpTunnel } from "./forward";
import { runTcpTunnel } from "./tcp";
import { multiCommand, initCommand, upCommand } from "./multi";
import { serveCommand } from "./serve";
import { updateCommand } from "./update";
import { loginCommand } from "./login";
import { chatCommand } from "./chat";
import { whoamiCommand, logsCommand, inspectCommand, replayCommand, webhookCommand } from "./commands";
import { topCommand, diffCommand, shareCommand, configCommand, completionCommand, deepDoctorChecks } from "./tools";

export const VERSION = "1.0.1";
const PROTOCOL_VERSION = 1;

function help(): string {
  return `tmin ${VERSION} — expose local apps through your own tunnel server.

Usage:
  tmin http <port> [--slot 1..10] [--slug NAME] [--random] [--http2] [--anonymous] [--target-host 127.0.0.1] [--json]
  tmin http2 <port> [--slot 1..10] [--slug NAME] [--random] [--anonymous] [--target-host 127.0.0.1] [--json]
  tmin tcp <port> [--anonymous] [--target-host 127.0.0.1] [--json]
  tmin multi <port1,port2,...> [--start-slot 1] [--target-host 127.0.0.1] [--anonymous] [--json]
  tmin up [--file tmin.json] [--json]   Start all tunnels defined in tmin.json
  tmin init [--force]                   Create a sample tmin.json manifest
  tmin serve <dir> [--port 0] [--slot 1..10] [--spa] [--anonymous] [--json]
  tmin login [--server URL] [--no-browser]  OAuth-style device flow (approve in browser)
  tmin login --token <secret>          Log in with an existing API token
  tmin login --password                Log in with username/password (creates a token)
  tmin logout                          Revoke token and clear local config
  tmin whoami [--json]                 Account summary, scopes, and usage
  tmin status [--json]                 Connection state + account summary
  tmin tunnels [--json]                List server-side tunnels
  tmin stop <tunnel-id>                Terminate a tunnel
  tmin logs [--route R] [--follow]     Recent or live request stream
  tmin inspect [--limit N]             List captured inspector requests
  tmin replay <inspId> [overrides]     Editable replay (--method, --path, --header, --body)
  tmin diff <inspId1> <inspId2>        Diff two captured requests/responses
  tmin top [--interval 2] [--json]     Live terminal dashboard / snapshot
  tmin share <slot|route> [--ttl 1h]   Mint route share token & print URL
  tmin chat [--room general] [--send]  Real-time team/route chat
  tmin webhook <list|add|test|remove>  Manage signed webhooks
  tmin token create [--name N] [--days D] [--scopes tunnel,api,read]
  tmin token rotate <token-id>         Rotate an API token secret
  tmin token list [--json]             List tokens (prefixes only)
  tmin token revoke <token-id>         Revoke a token
  tmin account [--json]                Show current account
  tmin usage [--json]                  Show bandwidth usage + quota
  tmin route list [--json]             List route assignments & live stats
  tmin route release <1..10>           Release a route slot (must be offline)
  tmin route policy <1..10> [flags]    Set policy, slug, CORS, rate-limit, mock, rewrite
  tmin route share <1..10> [--name N]  Create a route share token
  tmin config <list|get|set|unset>     Manage local non-secret CLI defaults
  tmin doctor [--deep]                 Connectivity diagnostics (no secrets printed)
  tmin completion <bash|zsh|fish>      Print shell completion script
  tmin update [--check] [--json]       Check for updates or pull & rebuild
  tmin version                          Print version
`;
}

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

function has(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.includes(a));
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const rest = argv.slice(1);
  const json = has(argv, "--json");
  let cfg = await loadConfig();

  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    const commands = ["http", "http2", "tcp", "multi", "up", "init", "serve", "login", "logout", "whoami", "status", "tunnels", "stop", "logs", "inspect", "replay", "diff", "top", "share", "chat", "webhook", "token", "account", "usage", "route", "config", "doctor", "completion", "update", "version"];
    console.log(json ? JSON.stringify({ version: VERSION, commands }) : help());
    return 0;
  }

  try {
    switch (cmd) {
      case "version":
      case "--version":
      case "-V":
        console.log(json ? JSON.stringify({ version: VERSION, protocol: PROTOCOL_VERSION }) : `tmin ${VERSION} (protocol ${PROTOCOL_VERSION})`);
        return 0;

      case "http":
      case "http2": {
        const port = Number(rest[0]);
        if (!rest[0] || !Number.isInteger(port)) {
          console.error(`Usage: tmin ${cmd} <port> [--slot 1..10] [--slug NAME] [--random] [--anonymous]`);
          return 2;
        }
        const explicitSlot = pick(rest, "--slot");
        let slot = explicitSlot ? Number(explicitSlot) : 1;
        let anonymous = has(rest, "--anonymous", "--anon");
        const customSlug = pick(rest, "--slug", "--name");
        const useRandom = has(rest, "--random");
        let aliasUrl: string | null = null;
        if (!anonymous && useRandom && !cfg.token && !explicitSlot) {
          anonymous = true;
        }
        if (!anonymous && (customSlug || useRandom)) {
          if (!cfg.token) {
            console.error("Not logged in. Run `tmin login` to create custom/random user routes, or use --anonymous.");
            return 2;
          }
          if (customSlug) {
            const list = await api<{ routes: Array<{ slot: number; slug: string | null; aliasUrl: string | null }> }>(cfg, "GET", "/api/v1/me/routes");
            const existing = list.data.routes.find((r) => r.slug === customSlug.toLowerCase());
            if (existing && (!explicitSlot || existing.slot === slot)) {
              slot = existing.slot;
              aliasUrl = existing.aliasUrl;
            } else {
              const alloc = await api<{ route: { slot: number; aliasUrl: string | null } }>(cfg, "POST", "/api/v1/routes", {
                ...(explicitSlot ? { slot } : {}),
                slug: customSlug,
              });
              slot = alloc.data.route.slot;
              aliasUrl = alloc.data.route.aliasUrl;
            }
          } else if (useRandom) {
            const alloc = await api<{ route: { slot: number; aliasUrl: string | null } }>(cfg, "POST", "/api/v1/routes", {
              ...(explicitSlot ? { slot } : {}),
              random: true,
            });
            slot = alloc.data.route.slot;
            aliasUrl = alloc.data.route.aliasUrl;
          }
        }
        return runHttpTunnel(cfg, {
          port,
          slot,
          anonymous,
          targetHost: pick(rest, "--target-host") || "127.0.0.1",
          http2: cmd === "http2" || has(rest, "--http2"),
          aliasUrl,
          json,
        });
      }

      case "tcp": {
        const port = Number(rest[0]);
        if (!rest[0] || !Number.isInteger(port)) {
          console.error("Usage: tmin tcp <port> [--target-host 127.0.0.1] [--anonymous] [--json]");
          return 2;
        }
        return runTcpTunnel(cfg, {
          port,
          anonymous: has(rest, "--anonymous", "--anon"),
          targetHost: pick(rest, "--target-host") || "127.0.0.1",
          json,
        });
      }

      case "multi":
        return multiCommand(cfg, rest, json);

      case "init":
        return initCommand(rest, json);

      case "up":
        return upCommand(cfg, rest, json);

      case "serve":
        return serveCommand(cfg, rest, json);

      case "login":
        return await loginCommand(cfg, rest, json);

      case "logout": {
        if (cfg.token) {
          // Best-effort revoke of own token is not directly addressable; clear local state.
          try {
            const list = await api<{ tokens: Array<{ id: string; prefix: string }> }>(cfg, "GET", "/api/v1/tokens");
            const mine = list.data.tokens.find((t) => t.prefix === cfg.tokenPrefix);
            if (mine) await api(cfg, "DELETE", `/api/v1/tokens/${mine.id}`);
          } catch {
            undefined;
          }
        }
        cfg.token = null;
        cfg.tokenPrefix = null;
        cfg.username = null;
        await saveConfig(cfg);
        console.log(json ? JSON.stringify({ ok: true }) : "Logged out. Local token cleared.");
        return 0;
      }

      case "status": {
        const local = await readRuntime();
        let server: unknown = null;
        if (cfg.token) {
          try {
            const me = await api(cfg, "GET", "/api/v1/me");
            server = (me.data as { user: unknown }).user;
          } catch {
            server = null;
          }
        }
        if (json) {
          console.log(JSON.stringify({ server: cfg.server, user: cfg.username, tokenPrefix: cfg.tokenPrefix, account: server, localTunnels: local }));
        } else {
          console.log(`Server: ${cfg.server}\nUser: ${cfg.username || "(not logged in)"}${cfg.tokenPrefix ? ` (token ${cfg.tokenPrefix}…)` : ""}`);
          if (local.length === 0) console.log("No tunnels running in this CLI.");
          for (const t of local) {
            const age = Math.floor((Date.now() - t.startedAt) / 1000);
            let extra = `up ${age}s`;
            if (t.anonymous && t.expiresAt) extra += `, expires in ${Math.max(0, Math.floor((t.expiresAt - Date.now()) / 1000))}s`;
            console.log(`  ● ${t.publicUrl} → :${t.localPort} [${t.tunnelId}] ${extra}`);
          }
        }
        return 0;
      }

      case "tunnels": {
        const r = await api<{ tunnels: Array<{ id: string; routePath: string; publicUrl: string; status: string; label: string }> }>(cfg, "GET", "/api/v1/tunnels");
        if (json) console.log(JSON.stringify(r.data));
        else if (r.data.tunnels.length === 0) console.log("No tunnels.");
        else for (const t of r.data.tunnels) console.log(`${t.status === "online" ? "●" : "○"} ${t.publicUrl} (${t.id}) → ${t.label} [${t.status}]`);
        return 0;
      }

      case "stop": {
        const id = rest[0];
        if (!id) {
          console.error("Usage: tmin stop <tunnel-id>");
          return 2;
        }
        await api(cfg, "DELETE", `/api/v1/tunnels/${id}`);
        await removeRuntime(id).catch(() => undefined);
        console.log(json ? JSON.stringify({ ok: true }) : `Tunnel ${id} stopped.`);
        return 0;
      }

      case "token": {
        const sub = rest[0];
        if (sub === "create") {
          const name = pick(rest, "--name", "-n") || "cli";
          const days = pick(rest, "--days", "-d");
          const scopesRaw = pick(rest, "--scopes", "-s");
          const scopes = scopesRaw ? scopesRaw.split(",").map((x) => x.trim()).filter(Boolean) : undefined;
          const r = await api<{ token: { id: string; prefix: string; scopes?: string[] }; secret: string }>(cfg, "POST", "/api/v1/tokens", {
            name,
            ...(days ? { expiresInDays: Number(days) } : {}),
            ...(scopes ? { scopes } : {}),
          });
          if (json) console.log(JSON.stringify(r.data));
          else {
            console.log(`Token ${r.data.token.prefix}… created (scopes: ${(r.data.token.scopes || []).join(",")}).\nSECRET (copy now, shown once):\n${r.data.secret}`);
          }
          return 0;
        }
        if (sub === "rotate") {
          const id = rest[1];
          if (!id) {
            console.error("Usage: tmin token rotate <token-id>");
            return 2;
          }
          const r = await api<{ token: { id: string; prefix: string }; secret: string }>(cfg, "POST", `/api/v1/tokens/${id}/rotate`, {});
          if (json) console.log(JSON.stringify(r.data));
          else console.log(`Token rotated (${r.data.token.prefix}…).\nNEW SECRET (copy now, shown once):\n${r.data.secret}`);
          return 0;
        }
        if (sub === "list") {
          const r = await api<{ tokens: unknown[] }>(cfg, "GET", "/api/v1/tokens");
          if (json) console.log(JSON.stringify(r.data));
          else for (const t of r.data.tokens as Array<{ prefix: string; name: string; id: string; scopes?: string[] }>) console.log(`${t.prefix}…  ${t.name}  [${(t.scopes || []).join(",")}]  (${t.id})`);
          return 0;
        }
        if (sub === "revoke") {
          const id = rest[1];
          if (!id) {
            console.error("Usage: tmin token revoke <token-id>");
            return 2;
          }
          await api(cfg, "DELETE", `/api/v1/tokens/${id}`);
          console.log(json ? JSON.stringify({ ok: true }) : "Token revoked.");
          return 0;
        }
        console.error("Usage: tmin token <create|rotate|list|revoke>");
        return 2;
      }

      case "whoami":
        return await whoamiCommand(cfg, json);

      case "logs":
        return await logsCommand(cfg, rest, json);

      case "inspect":
        return await inspectCommand(cfg, rest, json);

      case "replay":
        return await replayCommand(cfg, rest, json);

      case "diff":
        return await diffCommand(cfg, rest, json);

      case "top":
        return await topCommand(cfg, rest, json);

      case "share":
        return await shareCommand(cfg, rest, json);

      case "webhook":
        return await webhookCommand(cfg, rest, json);

      case "chat":
        return await chatCommand(cfg, rest, json);

      case "account": {
        const r = await api(cfg, "GET", "/api/v1/me");
        if (json) console.log(JSON.stringify(r.data));
        else {
          const u = (r.data as { user: Record<string, unknown> }).user;
          console.log(`${u.username} (${u.role})\nBase URL: ${u.baseUrl}\nMax tunnels: ${u.maxTunnels}`);
        }
        return 0;
      }

      case "usage": {
        const r = await api(cfg, "GET", "/api/v1/me/usage");
        if (json) console.log(JSON.stringify(r.data));
        else {
          const u = (r.data as { usage: { uploadUsed: number; uploadLimit: number; downloadUsed: number; downloadLimit: number; periodEnd: string } }).usage;
          const f = (n: number) => (n < 0 ? "∞" : `${(n / 1048576).toFixed(1)} MB`);
          console.log(`Upload:   ${f(u.uploadUsed)} / ${f(u.uploadLimit)}\nDownload: ${f(u.downloadUsed)} / ${f(u.downloadLimit)}\nResets: ${u.periodEnd}`);
        }
        return 0;
      }

      case "route": {
        const sub = rest[0];
        if (sub === "list") {
          const r = await api(cfg, "GET", "/api/v1/me/routes");
          if (json) console.log(JSON.stringify(r.data));
          else {
            const d = r.data as { routes: Array<{ path: string; publicUrl: string; aliasUrl?: string | null; online: boolean; paused?: boolean; stats?: { requestsCount: number } }>; availableSlots: number[] };
            for (const x of d.routes) {
              const alias = x.aliasUrl ? ` (alias ${x.aliasUrl})` : "";
              const st = x.paused ? " [PAUSED]" : "";
              const cnt = x.stats ? ` · ${x.stats.requestsCount} reqs` : "";
              console.log(`${x.online ? "●" : "○"} ${x.publicUrl}${alias}${st}${cnt}`);
            }
            console.log(`Free slots: ${d.availableSlots.join(", ") || "none"}`);
          }
          return 0;
        }
        if (sub === "release") {
          const slot = Number(rest[1]);
          if (!Number.isInteger(slot) || slot < 1 || slot > 10) {
            console.error("Usage: tmin route release <1..10>");
            return 2;
          }
          const list = await api<{ routes: Array<{ id: string; slot: number }> }>(cfg, "GET", "/api/v1/me/routes");
          const route = list.data.routes.find((x) => x.slot === slot);
          if (!route) {
            console.error(`No route assigned for slot ${slot}.`);
            return 1;
          }
          await api(cfg, "DELETE", `/api/v1/routes/${route.id}`);
          console.log(json ? JSON.stringify({ ok: true }) : `Route slot ${slot} released.`);
          return 0;
        }
        if (sub === "policy") {
          const slot = Number(rest[1]);
          if (!Number.isInteger(slot) || slot < 1 || slot > 10) {
            console.error("Usage: tmin route policy <1..10> --mode <public|basic|bearer|ip_allowlist|share_token> [--user U] [--secret S] [--allowlist a,b] [--inspector on|off]");
            return 2;
          }
          const list = await api<{ routes: Array<{ id: string; slot: number }> }>(cfg, "GET", "/api/v1/me/routes");
          const route = list.data.routes.find((x) => x.slot === slot);
          if (!route) {
            console.error(`No route assigned for slot ${slot}.`);
            return 1;
          }
          const body: Record<string, unknown> = {};
          const mode = pick(rest, "--mode", "-m");
          const basicUser = pick(rest, "--user", "-u");
          const secret = pick(rest, "--secret");
          const allow = pick(rest, "--allowlist");
          const deny = pick(rest, "--denylist");
          const insp = pick(rest, "--inspector");
          const slug = pick(rest, "--slug");
          const paused = pick(rest, "--paused");
          const offlineMsg = pick(rest, "--offline-msg");
          const rateLimit = pick(rest, "--rate-limit");
          const corsFlag = pick(rest, "--cors");
          const corsOrigins = pick(rest, "--cors-origins");
          const mockFlag = pick(rest, "--mock");
          const mockStatus = pick(rest, "--mock-status");
          const mockBody = pick(rest, "--mock-body");
          const rewrite = pick(rest, "--rewrite");
          const removeHdrs = pick(rest, "--remove-headers");
          if (mode) body.mode = mode;
          if (basicUser) body.basicUser = basicUser;
          if (secret) body.secret = secret;
          if (allow !== null) body.allowlist = allow.split(",").map((x) => x.trim()).filter(Boolean);
          if (deny !== null) body.denylist = deny.split(",").map((x) => x.trim()).filter(Boolean);
          if (insp === "on" || insp === "true") body.inspectorEnabled = true;
          if (insp === "off" || insp === "false") body.inspectorEnabled = false;
          if (has(rest, "--random-slug")) body.randomSlug = true;
          else if (slug !== null) body.slug = slug;
          if (paused === "on" || paused === "true") body.paused = true;
          if (paused === "off" || paused === "false") body.paused = false;
          if (offlineMsg !== null) body.offlineMessage = offlineMsg;
          if (rateLimit !== null) body.rateLimitPerMin = Number(rateLimit);
          if (corsFlag !== null || corsOrigins !== null) {
            body.cors = {
              enabled: corsFlag === "off" || corsFlag === "false" ? false : true,
              origins: corsOrigins ? corsOrigins.split(",").map((x) => x.trim()).filter(Boolean) : ["*"],
            };
          }
          if (mockFlag !== null || mockStatus !== null || mockBody !== null) {
            body.mockResponse = {
              enabled: mockFlag === "off" || mockFlag === "false" ? false : true,
              status: mockStatus ? Number(mockStatus) : 200,
              contentType: "application/json",
              body: mockBody ?? "{}",
            };
          }
          if (rewrite !== null) body.rewritePrefix = rewrite;
          if (removeHdrs !== null) body.removeHeaders = removeHdrs.split(",").map((x) => x.trim()).filter(Boolean);
          const res = await api<{ route: { path: string; aliasUrl?: string | null; policy: { mode: string }; inspectorEnabled: boolean } }>(cfg, "PATCH", `/api/v1/routes/${route.id}/policy`, body);
          console.log(json ? JSON.stringify(res.data) : `Route ${res.data.route.aliasUrl || res.data.route.path}: policy=${res.data.route.policy.mode}, inspector=${res.data.route.inspectorEnabled ? "on" : "off"}`);
          return 0;
        }
        if (sub === "share") {
          const slot = Number(rest[1]);
          if (!Number.isInteger(slot) || slot < 1 || slot > 10) {
            console.error("Usage: tmin route share <1..10> [--name N] [--days D]");
            return 2;
          }
          const list = await api<{ routes: Array<{ id: string; slot: number; publicUrl: string }> }>(cfg, "GET", "/api/v1/me/routes");
          const route = list.data.routes.find((x) => x.slot === slot);
          if (!route) {
            console.error(`No route assigned for slot ${slot}.`);
            return 1;
          }
          const name = pick(rest, "--name", "-n") || "cli-share";
          const days = pick(rest, "--days", "-d");
          const r = await api<{ secret: string }>(cfg, "POST", `/api/v1/routes/${route.id}/share-tokens`, { name, ...(days ? { expiresInDays: Number(days) } : {}) });
          console.log(json ? JSON.stringify(r.data) : `Share URL (copy now):\n${route.publicUrl}?tmin_share=${r.data.secret}`);
          return 0;
        }
        console.error("Usage: tmin route <list|release|policy|share>");
        return 2;
      }

      case "config":
        return await configCommand(cfg, rest, json);

      case "completion":
        return completionCommand(rest);

      case "doctor":
        return await doctor(cfg, has(rest, "--deep"), json);

      case "update":
        return updateCommand(rest, json, VERSION);

      default:
        console.error(`Unknown command: ${cmd}\n` + help());
        return 2;
    }
  } catch (e: unknown) {
    const err = e as ApiError;
    if (json) console.log(JSON.stringify({ ok: false, code: err.code || "ERROR", message: err.message }));
    else console.error(`Error: ${explain(err)}`);
    return 1;
  }
}

async function doctor(cfg: CliConfig, deep: boolean, jsonOut: boolean): Promise<number> {
  const checks: Array<{ name: string; ok: boolean; detail: string }> = [];
  // 1. server URL parses
  let u: URL | null = null;
  try {
    u = new URL(cfg.server);
    checks.push({ name: "server-address", ok: true, detail: cfg.server });
  } catch {
    checks.push({ name: "server-address", ok: false, detail: `Invalid server URL: ${cfg.server}` });
  }
  // 2. DNS
  if (u) {
    try {
      const host = u.hostname;
      if (net.isIP(host)) {
        checks.push({ name: "dns", ok: true, detail: `${host} (literal IP)` });
      } else {
        await dns.promises.lookup(host);
        checks.push({ name: "dns", ok: true, detail: `${host} resolves` });
      }
    } catch {
      checks.push({ name: "dns", ok: false, detail: `Cannot resolve ${u.hostname}` });
    }
    // 3. TCP/TLS reachability
    const port = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
    const tls = u.protocol === "https:";
    const tcpOk = await new Promise<boolean>((resolve) => {
      const s = (tls ? require("node:tls").connect : net.connect)({ host: u!.hostname, port, timeout: 8000 }, () => {
        s.destroy();
        resolve(true);
      });
      s.on("error", () => resolve(false));
      s.on("timeout", () => {
        s.destroy();
        resolve(false);
      });
    });
    checks.push({ name: tls ? "tls-connectivity" : "tcp-connectivity", ok: tcpOk, detail: tcpOk ? `${u.hostname}:${port} reachable` : `${u.hostname}:${port} unreachable` });
    // 4. HTTP health + protocol version
    try {
      const h = await fetch(cfg.server.replace(/\/$/, "") + "/health").then((r) => r.json()) as { ok?: boolean };
      checks.push({ name: "server-health", ok: h.ok === true, detail: h.ok ? "GET /health ok" : "unexpected /health response" });
    } catch (e: unknown) {
      checks.push({ name: "server-health", ok: false, detail: `GET /health failed: ${(e as Error).message}` });
    }
    checks.push({ name: "protocol", ok: true, detail: `CLI protocol ${PROTOCOL_VERSION} (server negotiates on connect)` });
    // 5. auth state (no secrets printed)
    if (cfg.token) {
      try {
        const me = await api<{ user: { username: string } }>(cfg, "GET", "/api/v1/me");
        checks.push({ name: "auth", ok: true, detail: `token ${cfg.tokenPrefix}… valid for ${me.data.user.username}` });
      } catch {
        checks.push({ name: "auth", ok: false, detail: `saved token ${cfg.tokenPrefix}… invalid — run tmin login` });
      }
    } else {
      checks.push({ name: "auth", ok: true, detail: "no token saved (anonymous mode available)" });
    }
    if (deep) {
      checks.push(...(await deepDoctorChecks(cfg)));
    }
  }
  const allOk = checks.every((c) => c.ok);
  if (jsonOut) console.log(JSON.stringify({ ok: allOk, checks }));
  else {
    for (const c of checks) console.log(`${c.ok ? "✓" : "✗"} ${c.name}: ${c.detail}`);
  }
  return allOk ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(`Fatal: ${(e as Error).message}`);
    process.exit(1);
  },
);
