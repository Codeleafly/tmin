/**
 * Multi-room real-time chat REST + WebSocket control plane (/api/v1/chat/*).
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type WebSocket from "ws";
import { isRecord, newId, str, type AppConfig, type ErrorCode } from "../../../../packages/shared/src/index";
import type { Store, ChatMessageRow } from "../db/store";
import { sendJson, sendError, readJsonBody, clientIp } from "../http";
import { resolveAuth, resolveBearerSecret, requireActiveUser, requireScope } from "../auth/context";
import { audit } from "../auth/audit";
import { emitEvent } from "./events";

const MAX_CHAT_HISTORY = 500;
const ROOM_RE = /^(?:general|#[a-z0-9][a-z0-9_-]{0,48})$/;

interface ChatClient {
  ws: WebSocket;
  userId: string;
  username: string;
  role: "admin" | "user";
  room: string;
}

const chatClients = new Set<ChatClient>();

export function normalizeChatRoom(raw: unknown): string {
  if (typeof raw !== "string") return "general";
  const r = raw.trim().toLowerCase();
  if (!r) return "general";
  return ROOM_RE.test(r) ? r : "";
}

function listRoomsForUser(store: Store, userId: string): string[] {
  const set = new Set<string>(["general"]);
  for (const r of store.db.routes) {
    if (r.userId === userId || (r.collaborators || []).some((c) => c.userId === userId)) {
      set.add("#" + (r.slug || (r.slot === 1 ? r.usernameLower : `${r.usernameLower}-${r.slot}`)));
    }
  }
  for (const m of store.db.chatMessages) set.add(m.room);
  return [...set];
}

function broadcastRoom(room: string, frame: unknown): void {
  const raw = JSON.stringify(frame);
  for (const c of chatClients) {
    if (c.room !== room) continue;
    try {
      if (c.ws.readyState === 1) c.ws.send(raw);
    } catch {
      undefined;
    }
  }
}

function broadcastPresence(room: string): void {
  const users = [...new Set([...chatClients].filter((c) => c.room === room).map((c) => c.username))];
  broadcastRoom(room, { type: "presence", room, users });
}

export function closeAllChatClients(): void {
  for (const c of [...chatClients]) {
    chatClients.delete(c);
    try {
      c.ws.terminate();
    } catch {
      undefined;
    }
  }
}

export async function appendChatMessage(
  store: Store,
  user: { id: string; usernameLower: string; role: "admin" | "user" },
  room: string,
  text: string,
): Promise<ChatMessageRow> {
  const msg: ChatMessageRow = {
    id: newId("msg"),
    room,
    userId: user.id,
    username: user.usernameLower,
    role: user.role,
    text: text.trim().slice(0, 1000),
    at: Date.now(),
  };
  await store.tx(() => {
    store.db.chatMessages.push(msg);
    if (store.db.chatMessages.length > MAX_CHAT_HISTORY) {
      store.db.chatMessages.splice(0, store.db.chatMessages.length - MAX_CHAT_HISTORY);
    }
  });
  broadcastRoom(room, { type: "message", message: msg });
  emitEvent("chat.message", { message: msg }, null);
  return msg;
}

export async function handleChat(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  cfg: AppConfig,
  path: string,
  query: URLSearchParams,
  requestId: string,
): Promise<boolean> {
  if (!path.startsWith("/api/v1/chat")) return false;
  const method = (req.method || "GET").toUpperCase();
  const ip = clientIp(req, cfg.trustProxy);
  const ctx = resolveAuth(store, req);

  if (path === "/api/v1/chat/ws") {
    sendError(res, "BAD_REQUEST", "Use a WebSocket client at /api/v1/chat/ws.", undefined, requestId);
    return true;
  }

  let user: ReturnType<typeof requireActiveUser>;
  try {
    user = requireActiveUser(ctx);
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as ErrorCode;
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (method === "GET" && path === "/api/v1/chat/messages") {
    try {
      requireScope(ctx, "read");
    } catch (e: unknown) {
      sendError(res, "FORBIDDEN", (e as Error).message, undefined, requestId);
      return true;
    }
    const room = normalizeChatRoom(query.get("room") ?? "general");
    if (!room) {
      sendError(res, "BAD_REQUEST", "Invalid chat room name (use general or #slug).", undefined, requestId);
      return true;
    }
    const limit = Math.min(200, Math.max(1, Number(query.get("limit") || 50)));
    const messages = store.db.chatMessages.filter((m) => m.room === room).slice(-limit);
    sendJson(res, 200, { room, messages, rooms: listRoomsForUser(store, user.id) }, requestId);
    return true;
  }

  if (method === "POST" && path === "/api/v1/chat/messages") {
    try {
      requireScope(ctx, "api");
    } catch (e: unknown) {
      sendError(res, "FORBIDDEN", (e as Error).message, undefined, requestId);
      return true;
    }
    const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
    if (!isRecord(body) || !str(body.text, 1000)) {
      sendError(res, "BAD_REQUEST", "text (1..1000 chars) is required.", undefined, requestId);
      return true;
    }
    const room = normalizeChatRoom(body.room ?? "general");
    if (!room) {
      sendError(res, "BAD_REQUEST", "Invalid chat room name (use general or #slug).", undefined, requestId);
      return true;
    }
    const msg = await appendChatMessage(store, user, room, body.text as string);
    sendJson(res, 201, { message: msg }, requestId);
    return true;
  }

  const mDel = path.match(/^\/api\/v1\/chat\/messages\/([\w-]+)$/);
  if (mDel && method === "DELETE") {
    try {
      requireScope(ctx, "api");
    } catch (e: unknown) {
      sendError(res, "FORBIDDEN", (e as Error).message, undefined, requestId);
      return true;
    }
    const idx = store.db.chatMessages.findIndex((m) => m.id === mDel[1]);
    if (idx < 0) {
      sendError(res, "NOT_FOUND", "Chat message not found.", undefined, requestId);
      return true;
    }
    const msg = store.db.chatMessages[idx];
    if (msg.userId !== user.id && user.role !== "admin") {
      sendError(res, "FORBIDDEN", "Only the message author or an administrator can delete this message.", undefined, requestId);
      return true;
    }
    await store.tx(() => {
      store.db.chatMessages.splice(idx, 1);
    });
    broadcastRoom(msg.room, { type: "delete", id: msg.id, room: msg.room });
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "chat.delete", target: msg.id, result: "ok", ip });
    sendJson(res, 200, { ok: true }, requestId);
    return true;
  }

  return false;
}

export function handleChatUpgrade(ws: WebSocket, req: IncomingMessage, store: Store): void {
  const url = new URL(req.url || "/api/v1/chat/ws", "http://localhost");
  const qToken = url.searchParams.get("token") || "";
  const ctx = qToken ? resolveBearerSecret(store, qToken) : resolveAuth(store, req);
  if (!ctx.user || ctx.user.status !== "active") {
    try {
      ws.send(JSON.stringify({ type: "error", message: "Authentication required." }));
      ws.close(4401, "unauthorized");
    } catch {
      undefined;
    }
    return;
  }
  const initialRoom = normalizeChatRoom(url.searchParams.get("room") ?? "general") || "general";
  const client: ChatClient = {
    ws,
    userId: ctx.user.id,
    username: ctx.user.usernameLower,
    role: ctx.user.role,
    room: initialRoom,
  };
  chatClients.add(client);

  const sendHistory = (room: string) => {
    const messages = store.db.chatMessages.filter((m) => m.room === room).slice(-50);
    try {
      if (ws.readyState === 1) ws.send(JSON.stringify({ type: "history", room, messages, rooms: listRoomsForUser(store, client.userId) }));
    } catch {
      undefined;
    }
  };

  sendHistory(client.room);
  broadcastPresence(client.room);

  ws.on("message", (raw) => {
    void (async () => {
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(String(raw)) as Record<string, unknown>;
      } catch {
        return;
      }
      if (!isRecord(parsed)) return;
      if (parsed.type === "ping") {
        if (ws.readyState === 1) ws.send(JSON.stringify({ type: "pong", at: Date.now() }));
        return;
      }
      if (parsed.type === "join") {
        const next = normalizeChatRoom(parsed.room);
        if (!next) {
          if (ws.readyState === 1) ws.send(JSON.stringify({ type: "error", message: "Invalid room name." }));
          return;
        }
        const prev = client.room;
        client.room = next;
        if (prev !== next) broadcastPresence(prev);
        sendHistory(next);
        broadcastPresence(next);
        return;
      }
      if (parsed.type === "message") {
        if (ctx.via === "token" && !(ctx.scopes || []).some((s) => s === "api" || s === "admin")) {
          if (ws.readyState === 1) ws.send(JSON.stringify({ type: "error", message: "Token missing api scope." }));
          return;
        }
        const room = parsed.room !== undefined ? normalizeChatRoom(parsed.room) : client.room;
        if (!room || !str(parsed.text, 1000)) return;
        await appendChatMessage(store, ctx.user!, room, parsed.text as string);
      }
    })();
  });

  ws.on("close", () => {
    const prev = client.room;
    chatClients.delete(client);
    broadcastPresence(prev);
  });
  ws.on("error", () => {
    const prev = client.room;
    chatClients.delete(client);
    broadcastPresence(prev);
  });
}
