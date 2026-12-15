/** CLI Wave 2 tools: top, diff, share, config, completion, and deep doctor checks. */
import * as fs from "node:fs";
import * as net from "node:net";
import WebSocket from "ws";
import { saveConfig, readRuntime, configPath, defaultServer, type CliConfig } from "./config";
import { api } from "./api";

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

export async function topCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  if (!cfg.token) {
    console.error("Not logged in. Run `tmin login` first.");
    return 2;
  }
  const intervalSec = Math.max(1, Math.min(60, Number(pick(rest, "--interval", "-i") || "2") || 2));

  const fetchSnapshot = async () => {
    const [routesRes, tunnelsRes, analyticsRes, usageRes] = await Promise.all([
      api<{ routes: Array<{ id: string; slot: number; path: string; publicUrl: string; online: boolean; paused?: boolean; healthState?: { status: string; latencyMs: number | null }; circuitState?: { state: string } }> }>(cfg, "GET", "/api/v1/me/routes?includeShared=1"),
      api<{ tunnels: Array<{ id: string; routePath: string; status: string; label: string; upBytes: number; downBytes: number }> }>(cfg, "GET", "/api/v1/me/tunnels"),
      api<{ analytics: { summary: { totalRequests: number; totalErrors: number }; latency: { p50: number; p95: number }; hourlyBuckets: Array<{ requests: number }> } }>(cfg, "GET", "/api/v1/me/analytics"),
      api<{ usage: { uploadUsed: number; downloadUsed: number } }>(cfg, "GET", "/api/v1/me/usage"),
    ]);
    const lastHrReqs = analyticsRes.data.analytics.hourlyBuckets.slice(-1)[0]?.requests ?? 0;
    const rpm = Math.round((lastHrReqs / 60) * 10) / 10;
    return {
      at: new Date().toISOString(),
      routes: routesRes.data.routes,
      tunnels: tunnelsRes.data.tunnels,
      analytics: analyticsRes.data.analytics,
      usage: usageRes.data.usage,
      rpm,
    };
  };

  if (json) {
    const snap = await fetchSnapshot();
    console.log(JSON.stringify(snap));
    return 0;
  }

  let running = true;
  const stop = () => { running = false; };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);

  while (running) {
    const snap = await fetchSnapshot();
    const liveTunnels = snap.tunnels.filter((t) => t.status === "online");
    process.stdout.write("\x1b[2J\x1b[H");
    console.log(`tmin top  ·  ${cfg.server}  ·  ${snap.at}  (Ctrl+C to quit)`);
    console.log(`Requests: ${snap.analytics.summary.totalRequests}  Errors: ${snap.analytics.summary.totalErrors}  RPM(1h avg): ${snap.rpm}  p50: ${snap.analytics.latency.p50}ms  p95: ${snap.analytics.latency.p95}ms`);
    console.log(`Live tunnels: ${liveTunnels.length}  |  Usage today: ↑ ${(snap.usage.uploadUsed / 1024).toFixed(1)} KB  ↓ ${(snap.usage.downloadUsed / 1024).toFixed(1)} KB\n`);
    console.log("ROUTES");
    for (const r of snap.routes) {
      const h = r.healthState?.status || "unknown";
      const cb = r.circuitState?.state || "closed";
      console.log(`  ${r.online ? "●" : "○"} slot ${r.slot}  ${r.publicUrl}  health=${h}  circuit=${cb}${r.paused ? " [PAUSED]" : ""}`);
    }
    if (!running) break;
    await new Promise((res) => setTimeout(res, intervalSec * 1000));
  }
  process.off("SIGINT", stop);
  process.off("SIGTERM", stop);
  return 0;
}

interface InspItem {
  id: string;
  method: string;
  path: string;
  status: number;
  ms: number;
  reqHeaders: Record<string, string>;
  resHeaders: Record<string, string>;
  reqPreview: string;
  resPreview: string;
}

export async function diffCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const id1 = rest[0];
  const id2 = rest[1];
  if (!id1 || !id2) {
    console.error("Usage: tmin diff <inspId1> <inspId2> [--json]");
    return 2;
  }
  const [aRes, bRes] = await Promise.all([
    api<{ request: InspItem }>(cfg, "GET", `/api/v1/inspector/requests/${id1}`),
    api<{ request: InspItem }>(cfg, "GET", `/api/v1/inspector/requests/${id2}`),
  ]);
  const a = aRes.data.request;
  const b = bRes.data.request;

  const headerKeys = [...new Set([...Object.keys(a.resHeaders || {}), ...Object.keys(b.resHeaders || {})])].sort();
  const headersDiff: Array<{ key: string; left?: string; right?: string }> = [];
  for (const k of headerKeys) {
    if ((a.resHeaders || {})[k] !== (b.resHeaders || {})[k]) {
      headersDiff.push({ key: k, left: (a.resHeaders || {})[k], right: (b.resHeaders || {})[k] });
    }
  }
  const leftLines = (a.resPreview || "").split("\n");
  const rightLines = (b.resPreview || "").split("\n");
  const bodyDiff: string[] = [];
  const maxL = Math.max(leftLines.length, rightLines.length);
  for (let i = 0; i < maxL; i++) {
    const l = leftLines[i];
    const r = rightLines[i];
    if (l === r) {
      if (l !== undefined) bodyDiff.push(`  ${l}`);
    } else {
      if (l !== undefined) bodyDiff.push(`- ${l}`);
      if (r !== undefined) bodyDiff.push(`+ ${r}`);
    }
  }

  const out = {
    left: { id: a.id, method: a.method, path: a.path, status: a.status, ms: a.ms },
    right: { id: b.id, method: b.method, path: b.path, status: b.status, ms: b.ms },
    statusChanged: a.status !== b.status,
    headersDiff,
    bodyChanged: a.resPreview !== b.resPreview,
    bodyDiff,
  };
  if (json) {
    console.log(JSON.stringify(out));
    return 0;
  }
  console.log(`Diff ${a.id} (${a.method} ${a.path} -> ${a.status}, ${a.ms}ms) vs ${b.id} (${b.method} ${b.path} -> ${b.status}, ${b.ms}ms)`);
  if (headersDiff.length) {
    console.log("Response header differences:");
    for (const h of headersDiff) console.log(`  ${h.key}: ${h.left ?? "(none)"} -> ${h.right ?? "(none)"}`);
  }
  console.log(out.bodyChanged ? "Body diff:\n" + bodyDiff.join("\n") : "Response bodies are identical.");
  return 0;
}

function parseTtlSeconds(raw: string | null): number | null {
  if (!raw) return null;
  const m = raw.trim().toLowerCase().match(/^(\d+)(s|m|h|d)?$/);
  if (!m) return null;
  const n = Number(m[1]);
  const unit = m[2] || "h";
  const mult = unit === "s" ? 1 : unit === "m" ? 60 : unit === "h" ? 3600 : 86400;
  return Math.max(60, Math.min(31_536_000, n * mult));
}

export async function shareCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const target = rest.find((a) => !a.startsWith("-"));
  if (!target) {
    console.error("Usage: tmin share <slot|route> [--ttl 1h] [--name label] [--json]");
    return 2;
  }
  const ttlRaw = pick(rest, "--ttl");
  const ttlSec = parseTtlSeconds(ttlRaw);
  if (ttlRaw && ttlSec === null) {
    console.error("Invalid --ttl format (use e.g. 30m, 1h, 7d).");
    return 2;
  }
  const name = pick(rest, "--name", "-n") || "cli-share";
  const list = await api<{ routes: Array<{ id: string; slot: number; slug: string | null; path: string; publicUrl: string }> }>(cfg, "GET", "/api/v1/me/routes");
  const slotNum = Number(target);
  const route = list.data.routes.find((r) =>
    r.id === target ||
    r.slug === target.toLowerCase() ||
    r.path === target ||
    (Number.isInteger(slotNum) && r.slot === slotNum),
  );
  if (!route) {
    console.error(`No matching route found for "${target}".`);
    return 1;
  }
  const body: Record<string, unknown> = { name };
  if (ttlSec !== null) body.expiresInSeconds = ttlSec;
  const r = await api<{ shareToken: { id: string; name: string; prefix: string; expiresAt: number | null }; secret: string }>(
    cfg,
    "POST",
    `/api/v1/routes/${route.id}/share-tokens`,
    body,
  );
  const shareUrl = `${route.publicUrl}?tmin_share=${r.data.secret}`;
  if (json) console.log(JSON.stringify({ ...r.data, shareUrl, routePath: route.path }));
  else console.log(`Share URL (copy now):\n${shareUrl}`);
  return 0;
}

const SECRET_KEYS = new Set(["token", "secret", "password"]);

export async function configCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const sub = rest[0] || "list";
  const defaults = cfg.defaults || {};

  if (sub === "list" || sub === "show") {
    const safe = {
      server: cfg.server,
      username: cfg.username,
      token: cfg.token ? `${cfg.tokenPrefix || "tm_"}… (redacted)` : null,
      defaults,
      configFile: configPath(),
    };
    if (json) console.log(JSON.stringify(safe));
    else {
      console.log(`server: ${safe.server}\nuser: ${safe.username || "-"}\ntoken: ${safe.token || "-"}\nfile: ${safe.configFile}`);
      for (const [k, v] of Object.entries(defaults)) console.log(`${k}: ${v}`);
    }
    return 0;
  }

  if (sub === "get") {
    const key = rest[1];
    if (!key) {
      console.error("Usage: tmin config get <key>");
      return 2;
    }
    if (SECRET_KEYS.has(key.toLowerCase())) {
      const val = cfg.token ? `${cfg.tokenPrefix || "tm_"}… (redacted)` : null;
      console.log(json ? JSON.stringify({ key, value: val }) : (val || "(unset)"));
      return 0;
    }
    const val = key === "server" ? cfg.server : key === "username" ? cfg.username : (defaults[key] ?? null);
    console.log(json ? JSON.stringify({ key, value: val }) : (val ?? "(unset)"));
    return 0;
  }

  if (sub === "set") {
    const key = rest[1];
    const val = rest[2];
    if (!key || val === undefined) {
      console.error("Usage: tmin config set <key> <value>");
      return 2;
    }
    if (SECRET_KEYS.has(key.toLowerCase())) {
      console.error("Cannot store secrets via `tmin config set`. Use `tmin login --token <secret>`.");
      return 2;
    }
    if (key === "server") {
      cfg.server = val.replace(/\/$/, "");
    } else {
      cfg.defaults = { ...defaults, [key]: val };
    }
    await saveConfig(cfg);
    console.log(json ? JSON.stringify({ ok: true, key, value: key === "server" ? cfg.server : val }) : `${key} set to ${key === "server" ? cfg.server : val}`);
    return 0;
  }

  if (sub === "unset") {
    const key = rest[1];
    if (!key) {
      console.error("Usage: tmin config unset <key>");
      return 2;
    }
    if (key === "server") {
      cfg.server = defaultServer();
    } else if (cfg.defaults && key in cfg.defaults) {
      delete cfg.defaults[key];
    }
    await saveConfig(cfg);
    console.log(json ? JSON.stringify({ ok: true, key }) : `${key} unset.`);
    return 0;
  }

  console.error("Usage: tmin config <list|get|set|unset>");
  return 2;
}

export function completionCommand(rest: string[]): number {
  const shell = (rest[0] || "bash").toLowerCase();
  const cmds = "http http2 tcp multi up init serve login logout whoami status tunnels stop logs inspect replay diff top share chat webhook token account usage route config doctor completion update version";
  if (shell === "bash") {
    console.log(`# bash completion for tmin
_tmin_completions() {
  local cur="\${COMP_WORDS[COMP_CWORD]}"
  if [[ \${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "\${cur}") )
  fi
}
complete -F _tmin_completions tmin`);
    return 0;
  }
  if (shell === "zsh") {
    console.log(`#compdef tmin
_tmin() {
  local -a commands
  commands=(${cmds.split(" ").map((c) => `'${c}'`).join(" ")})
  _describe 'command' commands
}
compdef _tmin tmin`);
    return 0;
  }
  if (shell === "fish") {
    console.log(cmds.split(" ").map((c) => `complete -c tmin -f -n "__fish_use_subcommand" -a "${c}"`).join("\n"));
    return 0;
  }
  console.error("Usage: tmin completion <bash|zsh|fish>");
  return 2;
}

export async function deepDoctorChecks(cfg: CliConfig): Promise<Array<{ name: string; ok: boolean; detail: string }>> {
  const out: Array<{ name: string; ok: boolean; detail: string }> = [];
  const base = cfg.server.replace(/\/$/, "");

  // 1. Auth scopes + SSE probe
  if (cfg.token) {
    try {
      const me = await api<{ scopes?: string[] }>(cfg, "GET", "/api/v1/me");
      const scopes = me.data.scopes || [];
      out.push({ name: "auth-scopes", ok: scopes.length > 0, detail: `scopes: ${scopes.join(", ") || "none"}` });
    } catch (e) {
      out.push({ name: "auth-scopes", ok: false, detail: `failed: ${(e as Error).message}` });
    }
    try {
      const sseRes = await fetch(`${base}/api/v1/events/stream?once=1`, { headers: { authorization: `Bearer ${cfg.token}` } });
      await sseRes.text();
      out.push({ name: "sse-stream", ok: sseRes.ok, detail: sseRes.ok ? "SSE /api/v1/events/stream reachable" : `HTTP ${sseRes.status}` });
    } catch (e) {
      out.push({ name: "sse-stream", ok: false, detail: (e as Error).message });
    }
  }

  // 2. WebSocket /tunnel handshake probe
  try {
    const wsUrl = base.replace(/^http/, "ws") + "/tunnel";
    const wsOk = await new Promise<boolean>((resolve) => {
      const ws = new WebSocket(wsUrl);
      const t = setTimeout(() => { try { ws.terminate(); } catch { undefined; } resolve(false); }, 5000);
      ws.on("open", () => { clearTimeout(t); try { ws.close(); } catch { undefined; } resolve(true); });
      ws.on("error", () => { clearTimeout(t); resolve(false); });
    });
    out.push({ name: "ws-tunnel-handshake", ok: wsOk, detail: wsOk ? "WS /tunnel upgrade ok" : "WS /tunnel upgrade failed" });
  } catch (e) {
    out.push({ name: "ws-tunnel-handshake", ok: false, detail: (e as Error).message });
  }

  // 3. Local target ports (from runtime or tmin.json)
  const ports = new Set<number>();
  for (const r of await readRuntime()) ports.add(r.localPort);
  try {
    if (fs.existsSync("tmin.json")) {
      const mf = JSON.parse(fs.readFileSync("tmin.json", "utf8")) as { tunnels?: Array<{ port?: number }> };
      for (const t of mf.tunnels || []) if (typeof t.port === "number") ports.add(t.port);
    }
  } catch {
    undefined;
  }
  for (const p of ports) {
    const ok = await new Promise<boolean>((resolve) => {
      const s = net.connect({ host: "127.0.0.1", port: p, timeout: 1500 }, () => { s.destroy(); resolve(true); });
      s.on("error", () => resolve(false));
      s.on("timeout", () => { s.destroy(); resolve(false); });
    });
    out.push({ name: `local-target:${p}`, ok, detail: ok ? `127.0.0.1:${p} listening` : `127.0.0.1:${p} not reachable` });
  }

  return out;
}
