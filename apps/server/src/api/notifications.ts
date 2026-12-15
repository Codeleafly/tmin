/**
 * In-app notification inbox API & helper (/api/v1/me/notifications*).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { isRecord, newId, type ErrorCode } from "../../../../packages/shared/src/index";
import type { Store, NotificationRow } from "../db/store";
import { sendJson, sendError, readJsonBody } from "../http";
import { resolveAuth, requireActiveUser, requireScope } from "../auth/context";
import { emitEvent } from "./events";

export function pushNotification(
  store: Store,
  userId: string,
  type: string,
  title: string,
  message: string,
  meta?: Record<string, unknown>,
): NotificationRow {
  const row: NotificationRow = {
    id: newId("ntf"),
    userId,
    type,
    title: title.slice(0, 120),
    message: message.slice(0, 500),
    read: false,
    createdAt: Date.now(),
    ...(meta ? { meta } : {}),
  };
  store.db.notifications.push(row);
  // Keep at most 100 notifications per user and 1000 globally.
  const userItems = store.db.notifications.filter((n) => n.userId === userId);
  if (userItems.length > 100) {
    const dropIds = new Set(userItems.slice(0, userItems.length - 100).map((n) => n.id));
    store.db.notifications = store.db.notifications.filter((n) => !dropIds.has(n.id));
  }
  if (store.db.notifications.length > 1000) {
    store.db.notifications.splice(0, store.db.notifications.length - 1000);
  }
  store.markDirty();
  emitEvent("notification", { notification: row }, userId);
  return row;
}

export async function handleNotifications(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  path: string,
  query: URLSearchParams,
  requestId: string,
): Promise<boolean> {
  if (!path.startsWith("/api/v1/me/notifications")) return false;
  const method = (req.method || "GET").toUpperCase();
  const ctx = resolveAuth(store, req);
  let user: ReturnType<typeof requireActiveUser>;
  try {
    user = requireActiveUser(ctx);
    requireScope(ctx, method === "GET" ? "read" : "api");
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as ErrorCode;
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (method === "GET" && path === "/api/v1/me/notifications") {
    const unreadOnly = query.get("unreadOnly") === "1" || query.get("unread") === "1";
    const mine = store.db.notifications.filter((n) => n.userId === user.id);
    const unreadCount = mine.filter((n) => !n.read).length;
    const list = (unreadOnly ? mine.filter((n) => !n.read) : mine).slice().sort((a, b) => b.createdAt - a.createdAt).slice(0, 100);
    sendJson(res, 200, { notifications: list, unreadCount }, requestId);
    return true;
  }

  if (method === "POST" && path === "/api/v1/me/notifications/read") {
    const body = (await readJsonBody(req, 8192)) as Record<string, unknown>;
    const ids = isRecord(body) && Array.isArray(body.ids) ? new Set(body.ids.filter((x): x is string => typeof x === "string")) : null;
    const all = !ids || (isRecord(body) && body.all === true);
    await store.tx(() => {
      for (const n of store.db.notifications) {
        if (n.userId !== user.id) continue;
        if (all || (ids && ids.has(n.id))) n.read = true;
      }
    });
    const unreadCount = store.db.notifications.filter((n) => n.userId === user.id && !n.read).length;
    sendJson(res, 200, { ok: true, unreadCount }, requestId);
    return true;
  }

  return false;
}
