/**
 * Time-series & latency analytics endpoints (/api/v1/me/analytics & /api/v1/admin/analytics).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { computeAnalytics, type ErrorCode } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { sendJson, sendError } from "../http";
import { resolveAuth, requireActiveUser, requireAdmin, requireScope } from "../auth/context";
import { liveCount } from "../tunnels/registry";
import { canReadRoute } from "./collaborators";

export async function handleAnalytics(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  path: string,
  query: URLSearchParams,
  requestId: string,
): Promise<boolean> {
  const method = (req.method || "GET").toUpperCase();
  if (method !== "GET") return false;

  if (path === "/api/v1/me/analytics") {
    const ctx = resolveAuth(store, req);
    let user: ReturnType<typeof requireActiveUser>;
    try {
      user = requireActiveUser(ctx);
      requireScope(ctx, "read");
    } catch (e: unknown) {
      const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as ErrorCode;
      sendError(res, code, (e as Error).message, undefined, requestId);
      return true;
    }
    const includeShared = query.get("includeShared") === "1";
    const routes = store.db.routes.filter((r) => (includeShared ? canReadRoute(r, user) : r.userId === user.id));
    const routeIds = new Set(routes.map((r) => r.id));
    const tunnelIds = new Set(store.db.tunnels.filter((t) => t.userId === user.id).map((t) => t.id));
    const logs = store.db.requestLogs.filter((l) => routeIds.has(l.routeId) || tunnelIds.has(l.tunnelId));
    sendJson(res, 200, { analytics: computeAnalytics(logs, routes) }, requestId);
    return true;
  }

  if (path === "/api/v1/admin/analytics") {
    const ctx = resolveAuth(store, req);
    try {
      requireAdmin(ctx);
    } catch {
      if (!ctx.user) sendError(res, "NOT_AUTHENTICATED", "Authentication required.", undefined, requestId);
      else sendError(res, "FORBIDDEN", "Administrator access required.", undefined, requestId);
      return true;
    }
    const analytics = computeAnalytics(store.db.requestLogs, store.db.routes);
    sendJson(res, 200, {
      analytics: {
        ...analytics,
        system: {
          totalUsers: store.db.users.length,
          activeUsers: store.db.users.filter((u) => u.status === "active").length,
          pendingUsers: store.db.users.filter((u) => u.status === "pending").length,
          liveTunnels: liveCount(),
          totalRoutes: store.db.routes.length,
        },
      },
    }, requestId);
    return true;
  }

  return false;
}
