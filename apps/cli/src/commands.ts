/** CLI power commands: logs, inspect, replay, webhook, whoami. */
import type { CliConfig } from "./config";
import { api } from "./api";

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

function has(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.includes(a));
}

export async function whoamiCommand(cfg: CliConfig, json: boolean): Promise<number> {
  if (!cfg.token) {
    console.error("Not logged in. Run `tmin login` first.");
    return 2;
  }
  const [me, usage, limits] = await Promise.all([
    api<{ user: Record<string, unknown>; scopes: string[] }>(cfg, "GET", "/api/v1/me"),
    api<{ usage: { uploadUsed: number; uploadLimit: number; downloadUsed: number; downloadLimit: number; periodEnd: string } }>(cfg, "GET", "/api/v1/me/usage"),
    api<{ limits: { maxTunnels: number; uploadLimitHuman: string } }>(cfg, "GET", "/api/v1/me/limits"),
  ]);
  if (json) {
    console.log(JSON.stringify({ server: cfg.server, tokenPrefix: cfg.tokenPrefix, ...me.data, ...usage.data, ...limits.data }));
    return 0;
  }
  const u = me.data.user;
  const usg = usage.data.usage;
  const fmt = (n: number) => (n < 0 ? "∞" : `${(n / 1048576).toFixed(2)} MB`);
  console.log(`User:     ${u.username} (${u.role}, ${u.status})`);
  console.log(`Email:    ${u.email}`);
  console.log(`2FA/TOTP: ${u.totpEnabled ? "enabled" : "disabled"}`);
  console.log(`Server:   ${cfg.server}`);
  console.log(`Base URL: ${u.baseUrl}`);
  console.log(`Token:    ${cfg.tokenPrefix || "-"}…  scopes: ${(me.data.scopes || []).join(", ")}`);
  console.log(`Tunnels:  max ${u.maxTunnels === -1 ? "unlimited" : limits.data.limits.maxTunnels}`);
  console.log(`Usage:    ↑ ${fmt(usg.uploadUsed)} / ${fmt(usg.uploadLimit)}  ·  ↓ ${fmt(usg.downloadUsed)} / ${fmt(usg.downloadLimit)}`);
  return 0;
}

export async function logsCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  if (!cfg.token) {
    console.error("Not logged in. Run `tmin login` first.");
    return 2;
  }
  const routeFilter = (pick(rest, "--route", "-r") || "").toLowerCase();
  const follow = has(rest, "--follow", "-f");
  const limit = Math.min(100, Math.max(1, Number(pick(rest, "--limit", "-n") || "30")));
  const res = await api<{ logs: Array<{ at: number; requestId: string; method: string; path: string; status: number; ms: number; routeId: string }> }>(
    cfg,
    "GET",
    "/api/v1/me/logs",
  );
  let logs = res.data.logs || [];
  if (routeFilter) {
    logs = logs.filter((l) => l.path.toLowerCase().includes(routeFilter) || l.routeId.toLowerCase() === routeFilter);
  }
  logs = logs.slice(0, limit);
  if (json && !follow) {
    console.log(JSON.stringify({ logs }));
    return 0;
  }
  for (const l of [...logs].reverse()) {
    if (json) console.log(JSON.stringify(l));
    else console.log(`${new Date(l.at).toISOString()}  ${l.status}  ${l.method.padEnd(6)} ${l.path}  (${l.ms}ms)`);
  }
  if (!follow) return 0;

  const ctrl = new AbortController();
  const stop = () => ctrl.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const streamRes = await fetch(`${cfg.server.replace(/\/$/, "")}/api/v1/events/stream`, {
      headers: { authorization: `Bearer ${cfg.token}` },
      signal: ctrl.signal,
    });
    if (!streamRes.ok || !streamRes.body) {
      console.error(`Failed to attach log stream (HTTP ${streamRes.status})`);
      return 1;
    }
    const reader = streamRes.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let idx: number;
      while ((idx = buf.indexOf("\n\n")) >= 0) {
        const block = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        const evLine = block.split("\n").find((l) => l.startsWith("event:"));
        const dataLine = block.split("\n").find((l) => l.startsWith("data:"));
        if (!evLine || !dataLine) continue;
        const ev = evLine.slice(6).trim();
        try {
          const parsed = JSON.parse(dataLine.slice(5).trim()) as { at: number; data: Record<string, unknown> };
          if (ev === "ready") continue;
          if (routeFilter && !JSON.stringify(parsed.data).toLowerCase().includes(routeFilter)) continue;
          if (json) console.log(JSON.stringify({ event: ev, ...parsed }));
          else if (ev === "inspector.request") {
            console.log(`${new Date(parsed.at).toISOString()}  ${parsed.data.status}  ${String(parsed.data.method || "").padEnd(6)} ${parsed.data.path}  (${parsed.data.ms}ms)`);
          } else {
            console.log(`${new Date(parsed.at).toISOString()}  [${ev}] ${JSON.stringify(parsed.data)}`);
          }
        } catch {
          undefined;
        }
      }
    }
  } catch (e: unknown) {
    if ((e as { name?: string }).name !== "AbortError") throw e;
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
  return 0;
}

export async function inspectCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const limit = Math.min(100, Math.max(1, Number(pick(rest, "--limit", "-n") || "20")));
  const routeId = pick(rest, "--route", "-r") || "";
  const q = new URLSearchParams({ limit: String(limit) });
  if (routeId) q.set("routeId", routeId);
  const r = await api<{ requests: Array<{ id: string; at: number; method: string; path: string; status: number; ms: number; pinned?: boolean }> }>(
    cfg,
    "GET",
    `/api/v1/inspector/requests?${q.toString()}`,
  );
  if (json) {
    console.log(JSON.stringify(r.data));
    return 0;
  }
  if (!r.data.requests.length) {
    console.log("No captured requests (enable inspector via `tmin route policy <slot> --inspector on`).");
    return 0;
  }
  for (const x of r.data.requests) {
    console.log(`${x.pinned ? "★" : " "} ${x.id}  ${x.status}  ${x.method.padEnd(6)} ${x.path}  (${x.ms}ms)`);
  }
  return 0;
}

export async function replayCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const id = rest.find((a) => !a.startsWith("-"));
  if (!id) {
    console.error("Usage: tmin replay <inspId> [--method M] [--path P] [--header K:V] [--body B]");
    return 2;
  }
  const bodyPayload: Record<string, unknown> = {};
  const m = pick(rest, "--method", "-X");
  const p = pick(rest, "--path", "-p");
  const b = pick(rest, "--body", "-d");
  if (m) bodyPayload.method = m.toUpperCase();
  if (p) bodyPayload.path = p;
  if (b !== null) bodyPayload.body = b;
  const headers: Record<string, string> = {};
  for (let i = 0; i < rest.length; i++) {
    if ((rest[i] === "--header" || rest[i] === "-H") && i + 1 < rest.length) {
      const raw = rest[i + 1];
      const sep = raw.indexOf(":");
      if (sep > 0) headers[raw.slice(0, sep).trim().toLowerCase()] = raw.slice(sep + 1).trim();
      i++;
    }
  }
  if (Object.keys(headers).length > 0) bodyPayload.headers = headers;

  const r = await api<{
    replayed: { requestId: string; status: number; ms: number; downBytes: number; preview: string };
    replay?: { status: number; durationMs: number; origStatus: number; bodyChanged: boolean; bodyPreview: string };
  }>(
    cfg,
    "POST",
    `/api/v1/inspector/requests/${id}/replay`,
    bodyPayload,
  );
  if (json) console.log(JSON.stringify(r.data));
  else {
    const rep = r.data.replayed;
    const extra = r.data.replay ? ` (was ${r.data.replay.origStatus}, bodyChanged=${r.data.replay.bodyChanged})` : "";
    console.log(`Replayed ${id} → HTTP ${rep.status}${extra} (${rep.ms}ms, ${rep.downBytes} bytes)`);
    if (rep.preview) console.log(rep.preview);
  }
  return 0;
}

export async function webhookCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const sub = rest[0];
  if (sub === "list") {
    const r = await api<{ webhooks: Array<{ id: string; url: string; events: string[]; lastStatus: number | null }> }>(cfg, "GET", "/api/v1/webhooks");
    if (json) console.log(JSON.stringify(r.data));
    else if (!r.data.webhooks.length) console.log("No webhooks.");
    else for (const w of r.data.webhooks) console.log(`${w.id}  ${w.url}  [${w.events.join(",")}]  last=${w.lastStatus ?? "-"}`);
    return 0;
  }
  if (sub === "add") {
    const url = rest[1];
    if (!url) {
      console.error("Usage: tmin webhook add <url> [--events tunnel.online,tunnel.offline]");
      return 2;
    }
    const evRaw = pick(rest, "--events", "-e");
    const events = evRaw ? evRaw.split(",").map((s) => s.trim()).filter(Boolean) : undefined;
    const r = await api<{ webhook: { id: string; url: string }; secret: string }>(cfg, "POST", "/api/v1/webhooks", { url, ...(events ? { events } : {}) });
    if (json) console.log(JSON.stringify(r.data));
    else console.log(`Webhook ${r.data.webhook.id} created.\nSigning secret (copy now):\n${r.data.secret}`);
    return 0;
  }
  if (sub === "test") {
    const id = rest[1];
    if (!id) {
      console.error("Usage: tmin webhook test <id>");
      return 2;
    }
    const r = await api<{ ok: boolean; status: number }>(cfg, "POST", `/api/v1/webhooks/${id}/test`, {});
    if (json) console.log(JSON.stringify(r.data));
    else console.log(r.data.ok ? `Delivered (HTTP ${r.data.status})` : `Delivery failed (HTTP ${r.data.status})`);
    return r.data.ok ? 0 : 1;
  }
  if (sub === "remove" || sub === "delete" || sub === "rm") {
    const id = rest[1];
    if (!id) {
      console.error("Usage: tmin webhook remove <id>");
      return 2;
    }
    await api(cfg, "DELETE", `/api/v1/webhooks/${id}`);
    console.log(json ? JSON.stringify({ ok: true }) : `Webhook ${id} removed.`);
    return 0;
  }
  console.error("Usage: tmin webhook <list|add|test|remove>");
  return 2;
}
