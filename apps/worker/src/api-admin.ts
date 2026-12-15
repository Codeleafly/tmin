/** Worker admin REST API handlers. Zero node:* imports. */
import { validateUsername } from "../../../packages/shared/src/usernames";
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore } from "./db";
import { hashPassword } from "./crypto";
import { jsonRes, errRes, readJsonBody, clientIp, requireAdmin, publicUser, audit, snapshotFor, type AuthCtx } from "./helpers";
import type { TunnelHubRuntime } from "./tunnel";
import type { RealtimeHub } from "./api-chat";

function pageOf<T>(items: T[], q: URLSearchParams) {
  const page = Math.max(1, Number(q.get("page") || 1));
  const limit = Math.min(100, Math.max(1, Number(q.get("limit") || 20)));
  return { data: items.slice((page - 1) * limit, (page - 1) * limit + limit), page, limit, total: items.length };
}

export async function handleWorkerAdmin(
  req: Request,
  store: WorkerStore,
  cfg: WorkerConfig,
  rt: TunnelHubRuntime,
  url: URL,
  ctx: AuthCtx,
  requestId: string,
  hub?: RealtimeHub,
): Promise<Response | null> {
  const path = url.pathname;
  if (!path.startsWith("/api/v1/admin")) return null;
  const method = req.method.toUpperCase();
  const ip = clientIp(req);
  const admin = requireAdmin(ctx);

  if (method === "POST" && path === "/api/v1/admin/users/approve-all") {
    const now = Date.now();
    const approved = [] as ReturnType<typeof publicUser>[];
    for (const u of store.db.users) {
      if (u.status === "pending") {
        u.status = "active";
        u.updatedAt = now;
        approved.push(publicUser(u, cfg));
      }
    }
    audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.approve-all", target: String(approved.length), result: "ok", ip });
    store.flush();
    return jsonRes(200, { approvedCount: approved.length, users: approved }, requestId);
  }
  if (method === "GET" && path === "/api/v1/admin/users") {
    const q = (url.searchParams.get("search") || "").toLowerCase();
    const status = url.searchParams.get("status") || "";
    let users = [...store.db.users];
    if (q) users = users.filter((u) => u.usernameLower.includes(q) || u.email.includes(q));
    if (status) users = users.filter((u) => u.status === status);
    users.sort((a, b) => (a.status === "pending" ? -1 : 1) - (b.status === "pending" ? -1 : 1) || b.createdAt - a.createdAt);
    const pg = pageOf(users, url.searchParams);
    return jsonRes(200, { ...pg, data: pg.data.map((u) => publicUser(u, cfg)) }, requestId);
  }
  const um = path.match(/^\/api\/v1\/admin\/users\/([\w-]+)(\/[\w-]+)?$/);
  if (um) {
    const target = store.db.users.find((u) => u.id === um[1]);
    if (!target) return errRes("NOT_FOUND", "User not found.", requestId);
    const sub = um[2] || "";
    if (method === "GET" && !sub) {
      const snap = snapshotFor(store, target, cfg);
      return jsonRes(200, { user: publicUser(target, cfg), usage: { up: snap.uploadUsed, down: snap.downloadUsed }, routes: store.db.routes.filter((r) => r.userId === target.id), tunnels: store.db.tunnels.filter((t) => t.userId === target.id).slice(-20) }, requestId);
    }
    const body = method === "PATCH" || method === "POST" ? await readJsonBody(req, 4096) : {};
    if (method === "PATCH" && sub === "/status") {
      const st = body.status;
      if (st !== "active" && st !== "suspended" && st !== "pending") return errRes("BAD_REQUEST", "status must be active, pending, or suspended.", requestId);
      if (st !== "active") {
        if (target.id === admin.id) return errRes("FORBIDDEN", "You cannot suspend or deactivate your own account.", requestId);
        if (target.role === "admin" && target.status === "active" && store.db.users.filter((u) => u.role === "admin" && u.status === "active").length <= 1) {
          return errRes("FORBIDDEN", "Cannot suspend the last active administrator.", requestId);
        }
      }
      target.status = st;
      target.updatedAt = Date.now();
      if (st !== "active") {
        for (const t of rt.liveForUser(target.id)) rt.terminateTunnel(t.id, st === "pending" ? "Account pending approval." : "Account suspended.");
      }
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.status", target: `${target.id}:${st}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
    }
    if (method === "PATCH" && sub === "/limits") {
      const n = (v: unknown) => (typeof v === "number" && v >= -1 && v <= 1e15 ? Math.floor(v) : undefined);
      const up = n(body.uploadLimit), down = n(body.downloadLimit), mt = n(body.maxTunnels);
      if (up === undefined && down === undefined && mt === undefined) return errRes("BAD_REQUEST", "Provide uploadLimit, downloadLimit or maxTunnels.", requestId);
      if (up !== undefined) target.uploadLimit = up;
      if (down !== undefined) target.downloadLimit = down;
      if (mt !== undefined) target.maxTunnels = mt;
      target.updatedAt = Date.now();
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.limits", target: target.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
    }
    if (method === "PATCH" && sub === "/role") {
      const role = body.role;
      if (role !== "admin" && role !== "user") return errRes("BAD_REQUEST", "role must be admin or user.", requestId);
      if (target.id === admin.id && role !== "admin") return errRes("FORBIDDEN", "You cannot demote your own account.", requestId);
      if (target.role === "admin" && role === "user" && store.db.users.filter((u) => u.role === "admin" && u.status === "active").length <= 1) {
        return errRes("FORBIDDEN", "Cannot demote the last active administrator.", requestId);
      }
      target.role = role;
      target.updatedAt = Date.now();
      if (role === "admin") { target.uploadLimit = -1; target.downloadLimit = -1; target.maxTunnels = -1; }
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.role", target: `${target.id}:${role}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
    }
    if (method === "PATCH" && sub === "/username") {
      const v = validateUsername(typeof body.username === "string" ? body.username : "");
      if (!v.ok) return errRes(v.code, v.message, requestId);
      if (store.db.users.some((u) => u.usernameLower === v.value && u.id !== target.id)) return errRes("USERNAME_TAKEN", "Username is already taken.", requestId);
      if (rt.liveForUser(target.id).length > 0) return errRes("ROUTE_CONFLICT", "User has live tunnels. Terminate them before renaming.", requestId);
      const old = target.usernameLower;
      target.username = v.value; target.usernameLower = v.value; target.updatedAt = Date.now();
      for (const r of store.db.routes) if (r.userId === target.id) r.usernameLower = v.value;
      for (const m of store.db.tunnels) if (m.userId === target.id && !m.anon) m.routePath = m.slot === 1 ? `/${v.value}` : `/${v.value}/${m.slot}`;
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.rename", target: `${old}->${v.value}`, result: "ok", ip });
      store.flush();
      return jsonRes(200, { user: publicUser(target, cfg) }, requestId);
    }
    if (method === "POST" && sub === "/revoke-sessions") {
      const now = Date.now();
      for (const s of store.db.sessions) if (s.userId === target.id && s.revokedAt === null) s.revokedAt = now;
      if (body.tokens !== false) for (const t of store.db.tokens) if (t.userId === target.id && t.revokedAt === null) t.revokedAt = now;
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.revoke", target: target.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
    if (method === "POST" && sub === "/reset-password") {
      const hashed = await hashPassword(typeof body.newPassword === "string" ? body.newPassword : "");
      target.passwordHash = hashed; target.updatedAt = Date.now();
      for (const s of store.db.sessions) if (s.userId === target.id && s.revokedAt === null) s.revokedAt = Date.now();
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.user.reset-password", target: target.id, result: "ok", ip });
      store.flush();
      return jsonRes(200, { ok: true }, requestId);
    }
  }
  if (method === "GET" && path === "/api/v1/admin/tunnels") return jsonRes(200, { live: rt.allLiveAdmin(), liveCount: rt.liveCount() }, requestId);
  const atm = path.match(/^\/api\/v1\/admin\/tunnels\/([\w-]+)$/);
  if (atm && method === "DELETE") {
    if (!rt.terminateTunnel(atm[1], "Terminated by administrator.")) return errRes("TUNNEL_NOT_FOUND", "Tunnel not found.", requestId);
    audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.tunnel.terminate", target: atm[1], result: "ok", ip });
    store.flush();
    return jsonRes(200, { ok: true }, requestId);
  }
  if (method === "GET" && path === "/api/v1/admin/anon") return jsonRes(200, { sessions: rt.anonListAdmin() }, requestId);
  if (method === "GET" && path === "/api/v1/admin/metrics") return jsonRes(200, { metrics: rt.metricsAdmin() }, requestId);
  if (method === "GET" && path === "/api/v1/admin/audit-logs/export") {
    const q = (url.searchParams.get("search") || "").toLowerCase();
    const format = (url.searchParams.get("format") || "json").toLowerCase();
    let rows = [...store.db.audit].sort((a, b) => b.at - a.at);
    if (q) rows = rows.filter((a) => `${a.action} ${a.actor} ${a.target} ${a.result}`.toLowerCase().includes(q));
    rows = rows.slice(0, 5000);
    if (format === "csv") {
      const csvCell = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
      const lines = ["at,actor,action,target,result,ip"];
      for (const a of rows) lines.push([new Date(a.at).toISOString(), a.actor, a.action, a.target, a.result, a.ip].map(csvCell).join(","));
      return new Response(lines.join("\n") + "\n", {
        status: 200,
        headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="tmin-audit.csv"', "x-request-id": requestId, "cache-control": "no-store" },
      });
    }
    return new Response(JSON.stringify({ exportedAt: new Date().toISOString(), total: rows.length, entries: rows }, null, 2), {
      status: 200,
      headers: { "content-type": "application/json; charset=utf-8", "content-disposition": 'attachment; filename="tmin-audit.json"', "x-request-id": requestId, "cache-control": "no-store" },
    });
  }
  if (method === "GET" && path === "/api/v1/admin/audit-logs") {
    const q = (url.searchParams.get("search") || "").toLowerCase();
    let rows = [...store.db.audit].sort((a, b) => b.at - a.at);
    if (q) rows = rows.filter((a) => `${a.action} ${a.actor} ${a.target} ${a.result}`.toLowerCase().includes(q));
    return jsonRes(200, pageOf(rows, url.searchParams), requestId);
  }
  if (path === "/api/v1/admin/config/quotas") {
    if (method === "GET") {
      return jsonRes(200, { quotas: { freeMaxConcurrentTunnels: cfg.freeMaxConcurrentTunnels, freeUploadLimitBytes: cfg.freeUploadLimitBytes, freeDownloadLimitBytes: cfg.freeDownloadLimitBytes, anonymousTtlSeconds: cfg.anonymousTtlSeconds, usageWarnPercent: cfg.usageWarnPercent } }, requestId);
    }
    if (method === "PATCH") {
      const body = await readJsonBody(req, 4096);
      const apply = (k: "freeMaxConcurrentTunnels" | "freeUploadLimitBytes" | "freeDownloadLimitBytes" | "anonymousTtlSeconds" | "usageWarnPercent", min: number, max: number) => {
        const v = body[k];
        if (v === undefined) return;
        if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) throw Object.assign(new Error(`${k} must be an integer ${min}..${max}.`), { code: "BAD_REQUEST" });
        cfg[k] = v;
      };
      apply("freeMaxConcurrentTunnels", 1, 10);
      apply("freeUploadLimitBytes", 0, 1e15);
      apply("freeDownloadLimitBytes", 0, 1e15);
      apply("anonymousTtlSeconds", 60, 7200);
      apply("usageWarnPercent", 1, 99);
      store.db.settings.quotas = {
        freeMaxConcurrentTunnels: cfg.freeMaxConcurrentTunnels, freeUploadLimitBytes: cfg.freeUploadLimitBytes,
        freeDownloadLimitBytes: cfg.freeDownloadLimitBytes, anonymousTtlSeconds: cfg.anonymousTtlSeconds, usageWarnPercent: cfg.usageWarnPercent,
      };
      audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.config.quotas", target: "global", result: "ok", ip });
      store.flush();
      return jsonRes(200, { quotas: store.db.settings.quotas }, requestId);
    }
  }
  if (method === "POST" && path === "/api/v1/admin/maintenance") {
    const body = await readJsonBody(req, 4096);
    store.db.settings.maintenanceMode = !!body.enabled;
    audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.maintenance", target: store.db.settings.maintenanceMode ? "on" : "off", result: "ok", ip });
    store.flush();
    return jsonRes(200, { maintenanceMode: store.db.settings.maintenanceMode }, requestId);
  }
  if (method === "POST" && path === "/api/v1/admin/announcement") {
    const body = await readJsonBody(req, 4096);
    const text = typeof body.text === "string" ? body.text.trim().slice(0, 500) : "";
    const levelRaw = typeof body.level === "string" ? body.level : "info";
    const level: "info" | "warn" | "critical" = levelRaw === "warn" || levelRaw === "critical" ? levelRaw : "info";
    const next = text ? { text, level, updatedAt: Date.now(), updatedBy: admin.usernameLower } : null;
    store.db.settings.announcement = next;
    if (hub) hub.emitEvent("announcement.updated", { announcement: next }, null);
    audit(store, { actorId: admin.id, actor: admin.usernameLower, action: "admin.announcement", target: next ? level : "cleared", result: "ok", ip });
    store.flush();
    return jsonRes(200, { announcement: next }, requestId);
  }
  if (method === "GET" && path === "/api/v1/admin/health") {
    return jsonRes(200, {
      health: {
        ok: true, uptimeSeconds: 0, liveTunnels: rt.liveCount(),
        db: { users: store.db.users.length, pendingUsers: store.db.users.filter((u) => u.status === "pending").length, routes: store.db.routes.length, usageRows: store.db.usage.length },
        maintenanceMode: store.db.settings.maintenanceMode,
      },
    }, requestId);
  }
  return null;
}
