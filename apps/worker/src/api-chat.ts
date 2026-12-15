/**
 * Worker DO real-time chat (REST + WS) & SSE event stream + announcement endpoint.
 * Zero node:* imports.
 */
import { str } from "../../../packages/shared/src/validate";
import type { CfWebSocket, CfWebSocketPair } from "./cf-types";
import type { WorkerStore, ChatMessageRow } from "./db";
import { newId } from "./crypto";
import { jsonRes, errRes, readJsonBody, clientIp, resolveAuth, resolveBearerSecret, requireActiveUser, requireScope, audit } from "./helpers";

declare const WebSocketPair: { new (): CfWebSocketPair };

const MAX_CHAT_HISTORY = 500;
const ROOM_RE = /^(?:general|#[a-z0-9][a-z0-9_-]{0,48})$/;
const enc = new TextEncoder();

export function normalizeChatRoom(raw: unknown): string {
  if (typeof raw !== "string") return "general";
  const r = raw.trim().toLowerCase();
  if (!r) return "general";
  return ROOM_RE.test(r) ? r : "";
}

function listRoomsForUser(store: WorkerStore, userId: string): string[] {
  const set = new Set<string>(["general"]);
  for (const r of store.db.routes) {
    if (r.userId === userId || (r.collaborators || []).some((c) => c.userId === userId)) {
      set.add("#" + (r.slug || (r.slot === 1 ? r.usernameLower : `${r.usernameLower}-${r.slot}`)));
    }
  }
  for (const m of store.db.chatMessages) set.add(m.room);
  return [...set];
}

interface SseSub {
  ctrl: ReadableStreamDefaultController<Uint8Array>;
  userId: string;
  isAdmin: boolean;
}

interface ChatSub {
  ws: CfWebSocket;
  userId: string;
  username: string;
  role: "admin" | "user";
  room: string;
}

export class RealtimeHub {
  private sseSubs = new Set<SseSub>();
  private chatSubs = new Set<ChatSub>();

  emitEvent(event: string, data: Record<string, unknown>, targetUserId: string | null = null): void {
    const chunk = enc.encode(`event: ${event}\ndata: ${JSON.stringify({ event, at: Date.now(), data })}\n\n`);
    for (const s of [...this.sseSubs]) {
      if (targetUserId !== null && s.userId !== targetUserId && !s.isAdmin) continue;
      try {
        s.ctrl.enqueue(chunk);
      } catch {
        this.sseSubs.delete(s);
      }
    }
  }

  private broadcastRoom(room: string, frame: unknown): void {
    const raw = JSON.stringify(frame);
    for (const c of [...this.chatSubs]) {
      if (c.room !== room) continue;
      try {
        if (c.ws.readyState === 1) c.ws.send(raw);
      } catch {
        this.chatSubs.delete(c);
      }
    }
  }

  private broadcastPresence(room: string): void {
    const users = [...new Set([...this.chatSubs].filter((c) => c.room === room).map((c) => c.username))];
    this.broadcastRoom(room, { type: "presence", room, users });
  }

  appendMessage(store: WorkerStore, user: { id: string; usernameLower: string; role: "admin" | "user" }, room: string, text: string): ChatMessageRow {
    const msg: ChatMessageRow = {
      id: newId("msg"),
      room,
      userId: user.id,
      username: user.usernameLower,
      role: user.role,
      text: text.trim().slice(0, 1000),
      at: Date.now(),
    };
    store.db.chatMessages.push(msg);
    if (store.db.chatMessages.length > MAX_CHAT_HISTORY) {
      store.db.chatMessages.splice(0, store.db.chatMessages.length - MAX_CHAT_HISTORY);
    }
    store.flush();
    this.broadcastRoom(room, { type: "message", message: msg });
    this.emitEvent("chat.message", { message: msg }, null);
    return msg;
  }

  handleChatWs(req: Request, store: WorkerStore, url: URL): Response | Promise<Response> {
    return (async () => {
      const qToken = url.searchParams.get("token") || "";
      const ctx = qToken ? await resolveBearerSecret(store, qToken) : await resolveAuth(store, req);
      if (!ctx.user || ctx.user.status !== "active") {
        return errRes("NOT_AUTHENTICATED", "Authentication required.");
      }
      const pair = new WebSocketPair();
      const client = pair[0];
      const server = pair[1];
      server.accept();

      const sub: ChatSub = {
        ws: server,
        userId: ctx.user.id,
        username: ctx.user.usernameLower,
        role: ctx.user.role,
        room: normalizeChatRoom(url.searchParams.get("room") ?? "general") || "general",
      };
      this.chatSubs.add(sub);

      const sendHistory = (room: string) => {
        const messages = store.db.chatMessages.filter((m) => m.room === room).slice(-50);
        try {
          if (server.readyState === 1) server.send(JSON.stringify({ type: "history", room, messages, rooms: listRoomsForUser(store, sub.userId) }));
        } catch {
          undefined;
        }
      };
      sendHistory(sub.room);
      this.broadcastPresence(sub.room);

      server.addEventListener("message", (ev) => {
        let parsed: Record<string, unknown>;
        try {
          parsed = JSON.parse(String(ev.data)) as Record<string, unknown>;
        } catch {
          return;
        }
        if (!parsed || typeof parsed !== "object") return;
        if (parsed.type === "ping") {
          if (server.readyState === 1) server.send(JSON.stringify({ type: "pong", at: Date.now() }));
          return;
        }
        if (parsed.type === "join") {
          const next = normalizeChatRoom(parsed.room);
          if (!next) {
            if (server.readyState === 1) server.send(JSON.stringify({ type: "error", message: "Invalid room name." }));
            return;
          }
          const prev = sub.room;
          sub.room = next;
          if (prev !== next) this.broadcastPresence(prev);
          sendHistory(next);
          this.broadcastPresence(next);
          return;
        }
        if (parsed.type === "message") {
          if (ctx.via === "token" && !(ctx.scopes || []).some((s) => s === "api" || s === "admin")) {
            if (server.readyState === 1) server.send(JSON.stringify({ type: "error", message: "Token missing api scope." }));
            return;
          }
          const room = parsed.room !== undefined ? normalizeChatRoom(parsed.room) : sub.room;
          if (!room || !str(parsed.text, 1000)) return;
          this.appendMessage(store, ctx.user!, room, parsed.text as string);
        }
      });

      const drop = () => {
        const prev = sub.room;
        this.chatSubs.delete(sub);
        this.broadcastPresence(prev);
      };
      server.addEventListener("close", drop);
      server.addEventListener("error", drop);

      return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
    })();
  }

  async handleRoutes(req: Request, store: WorkerStore, url: URL, requestId: string): Promise<Response | null> {
    const path = url.pathname;
    const method = req.method.toUpperCase();
    const ip = clientIp(req);

    if (method === "GET" && path === "/api/v1/announcement") {
      return jsonRes(200, { announcement: store.db.settings.announcement ?? null }, requestId);
    }

    if (method === "GET" && path === "/api/v1/events/stream") {
      const ctx = await resolveAuth(store, req);
      const user = requireActiveUser(ctx);
      requireScope(ctx, "read");
      if (url.searchParams.get("once") === "1") {
        const body = `event: ready\ndata: ${JSON.stringify({ at: Date.now(), userId: user.id })}\n\n`;
        return new Response(body, {
          status: 200,
          headers: { "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache", "x-request-id": requestId },
        });
      }
      let subRef: SseSub | null = null;
      const stream = new ReadableStream<Uint8Array>({
        start: (ctrl) => {
          subRef = { ctrl, userId: user.id, isAdmin: user.role === "admin" };
          this.sseSubs.add(subRef);
          ctrl.enqueue(enc.encode(`event: ready\ndata: ${JSON.stringify({ at: Date.now(), userId: user.id })}\n\n`));
        },
        cancel: () => {
          if (subRef) this.sseSubs.delete(subRef);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-cache", "x-request-id": requestId },
      });
    }

    if (!path.startsWith("/api/v1/chat")) return null;
    if (path === "/api/v1/chat/ws") {
      return errRes("BAD_REQUEST", "Use a WebSocket client at /api/v1/chat/ws.", requestId);
    }
    const ctx = await resolveAuth(store, req);
    const user = requireActiveUser(ctx);

    if (method === "GET" && path === "/api/v1/chat/messages") {
      requireScope(ctx, "read");
      const room = normalizeChatRoom(url.searchParams.get("room") ?? "general");
      if (!room) return errRes("BAD_REQUEST", "Invalid chat room name (use general or #slug).", requestId);
      const limit = Math.min(200, Math.max(1, Number(url.searchParams.get("limit") || 50)));
      const messages = store.db.chatMessages.filter((m) => m.room === room).slice(-limit);
      return jsonRes(200, { room, messages, rooms: listRoomsForUser(store, user.id) }, requestId);
    }

    if (method === "POST" && path === "/api/v1/chat/messages") {
      requireScope(ctx, "api");
      const body = await readJsonBody(req, 4096);
      if (!str(body.text, 1000)) return errRes("BAD_REQUEST", "text (1..1000 chars) is required.", requestId);
      const room = normalizeChatRoom(body.room ?? "general");
      if (!room) return errRes("BAD_REQUEST", "Invalid chat room name (use general or #slug).", requestId);
      const msg = this.appendMessage(store, user, room, body.text as string);
      return jsonRes(201, { message: msg }, requestId);
    }

    const mDel = path.match(/^\/api\/v1\/chat\/messages\/([\w-]+)$/);
    if (mDel && method === "DELETE") {
      requireScope(ctx, "api");
      const idx = store.db.chatMessages.findIndex((m) => m.id === mDel[1]);
      if (idx < 0) return errRes("NOT_FOUND", "Chat message not found.", requestId);
      const msg = store.db.chatMessages[idx];
      if (msg.userId !== user.id && user.role !== "admin") {
        return errRes("FORBIDDEN", "Only the message author or an administrator can delete this message.", requestId);
      }
      store.db.chatMessages.splice(idx, 1);
      store.flush();
      this.broadcastRoom(msg.room, { type: "delete", id: msg.id, room: msg.room });
      audit(store, { actorId: user.id, actor: user.usernameLower, action: "chat.delete", target: msg.id, result: "ok", ip });
      return jsonRes(200, { ok: true }, requestId);
    }

    return null;
  }
}
