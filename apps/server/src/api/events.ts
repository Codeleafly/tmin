/**
 * Real-Time SSE Event Stream (/api/v1/events/stream) + Announcement endpoint (/api/v1/announcement).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { ErrorCode } from "../../../../packages/shared/src/index";
import type { Store } from "../db/store";
import { sendJson, sendError } from "../http";
import { resolveAuth, requireActiveUser, requireScope } from "../auth/context";

interface SseClient {
  res: ServerResponse;
  userId: string;
  isAdmin: boolean;
  timer: NodeJS.Timeout;
}

const clients = new Set<SseClient>();

export function emitEvent(
  event: string,
  data: Record<string, unknown>,
  targetUserId: string | null = null,
): void {
  const payload = `event: ${event}\ndata: ${JSON.stringify({ event, at: Date.now(), data })}\n\n`;
  for (const c of clients) {
    if (targetUserId !== null && c.userId !== targetUserId && !c.isAdmin) continue;
    try {
      c.res.write(payload);
    } catch {
      cleanupClient(c);
    }
  }
}

function cleanupClient(c: SseClient): void {
  if (!clients.delete(c)) return;
  clearInterval(c.timer);
  try {
    if (!c.res.writableEnded) c.res.end();
    c.res.socket?.destroy();
  } catch {
    undefined;
  }
}

export function closeAllEvents(): void {
  for (const c of [...clients]) cleanupClient(c);
}

export async function handleEvents(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  path: string,
  query: URLSearchParams,
  requestId: string,
): Promise<boolean> {
  const method = (req.method || "GET").toUpperCase();

  if (method === "GET" && path === "/api/v1/announcement") {
    sendJson(res, 200, { announcement: store.db.settings.announcement ?? null }, requestId);
    return true;
  }

  if (method === "GET" && path === "/api/v1/events/stream") {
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

    res.writeHead(200, {
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-cache, no-transform",
      "x-request-id": requestId,
    });
    res.write(`event: ready\ndata: ${JSON.stringify({ at: Date.now(), userId: user.id })}\n\n`);

    if (query.get("once") === "1") {
      res.end();
      return true;
    }

    const timer = setInterval(() => {
      try {
        res.write(": ping\n\n");
      } catch {
        cleanupClient(client);
      }
    }, 25_000);
    timer.unref?.();

    const client: SseClient = { res, userId: user.id, isAdmin: user.role === "admin", timer };
    clients.add(client);
    req.on("close", () => cleanupClient(client));
    res.on("close", () => cleanupClient(client));
    return true;
  }

  return false;
}
