/**
 * Signed Webhooks API + bounded async dispatcher with SSRF private-IP guard.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { isRecord, newId, str, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store, WebhookRow } from "../db/store";
import { sendJson, sendError, readJsonBody } from "../http";
import { resolveAuth, requireActiveUser } from "../auth/context";
import { logger } from "../logger";

export const WEBHOOK_EVENTS = new Set([
  "tunnel.online",
  "tunnel.offline",
  "quota.exceeded",
  "route.policy_denied",
  "webhook.test",
]);

function isPrivateHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h === "::1" || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^127\.|^10\.|^192\.168\.|^169\.254\.|^0\./.test(h)) return true;
  const m = h.match(/^172\.(\d+)\./);
  if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
  return false;
}

export function validateWebhookUrl(raw: string, allowPrivate: boolean): { ok: true; url: string } | { ok: false; message: string } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return { ok: false, message: "Invalid webhook URL." };
  }
  if (u.protocol !== "https:" && (!allowPrivate || u.protocol !== "http:")) {
    return { ok: false, message: allowPrivate ? "Use http:// or https://." : "Webhook URL must use https:// in production." };
  }
  if (!allowPrivate && isPrivateHost(u.hostname)) {
    return { ok: false, message: "Private/loopback webhook destinations are blocked in production." };
  }
  return { ok: true, url: u.toString() };
}

async function deliver(store: Store, hook: WebhookRow, event: string, payload: Record<string, unknown>): Promise<number> {
  const body = JSON.stringify({ event, at: Date.now(), data: payload });
  const sig = createHmac("sha256", hook.secret).update(body).digest("hex");
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 5000);
    t.unref?.();
    const res = await fetch(hook.url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-tmin-event": event,
        "x-tmin-signature": `sha256=${sig}`,
      },
      body,
      signal: ctrl.signal,
    });
    clearTimeout(t);
    hook.lastDeliveryAt = Date.now();
    hook.lastStatus = res.status;
    store.markDirty();
    return res.status;
  } catch (e) {
    hook.lastDeliveryAt = Date.now();
    hook.lastStatus = 0;
    store.markDirty();
    logger.debug("webhook delivery failed", { hookId: hook.id, err: String(e) });
    return 0;
  }
}

export function emitWebhook(store: Store, userId: string, event: string, payload: Record<string, unknown>): void {
  const hooks = store.db.webhooks.filter((w) => w.userId === userId && w.enabled && w.events.includes(event));
  for (const h of hooks) {
    void deliver(store, h, event, payload);
  }
}

export async function handleWebhooks(
  req: IncomingMessage,
  res: ServerResponse,
  store: Store,
  cfg: AppConfig,
  path: string,
  requestId: string,
): Promise<boolean> {
  if (!path.startsWith("/api/v1/webhooks")) return false;
  const method = (req.method || "GET").toUpperCase();
  const ctx = resolveAuth(store, req);
  let user: ReturnType<typeof requireActiveUser>;
  try {
    user = requireActiveUser(ctx);
  } catch (e: unknown) {
    const code = ((e as { code?: string }).code || "NOT_AUTHENTICATED") as Parameters<typeof sendError>[1];
    sendError(res, code, (e as Error).message, undefined, requestId);
    return true;
  }

  if (path === "/api/v1/webhooks" && method === "GET") {
    const list = store.db.webhooks
      .filter((w) => w.userId === user.id)
      .map((w) => ({
        id: w.id,
        url: w.url,
        events: w.events,
        enabled: w.enabled,
        secretPrefix: w.secret.slice(0, 8) + "…",
        createdAt: w.createdAt,
        lastDeliveryAt: w.lastDeliveryAt,
        lastStatus: w.lastStatus,
      }));
    sendJson(res, 200, { webhooks: list }, requestId);
    return true;
  }

  if (path === "/api/v1/webhooks" && method === "POST") {
    const body = (await readJsonBody(req, 4096)) as Record<string, unknown>;
    if (!isRecord(body) || !str(body.url, 512)) {
      sendError(res, "BAD_REQUEST", "url is required.", undefined, requestId);
      return true;
    }
    const v = validateWebhookUrl(String(body.url).trim(), cfg.webhookAllowPrivate);
    if (!v.ok) {
      sendError(res, "BAD_REQUEST", v.message, undefined, requestId);
      return true;
    }
    const existing = store.db.webhooks.filter((w) => w.userId === user.id);
    if (existing.length >= 10) {
      sendError(res, "CONFLICT", "Maximum 10 webhooks per account.", undefined, requestId);
      return true;
    }
    const rawEvents = Array.isArray(body.events) ? body.events.filter((e): e is string => typeof e === "string" && WEBHOOK_EVENTS.has(e)) : [];
    const events = rawEvents.length ? rawEvents : ["tunnel.online", "tunnel.offline", "quota.exceeded"];
    const secret = `whsec_${randomBytes(20).toString("hex")}`;
    const row: WebhookRow = {
      id: newId("whk"),
      userId: user.id,
      url: v.url,
      events,
      secret,
      enabled: true,
      createdAt: Date.now(),
      lastDeliveryAt: null,
      lastStatus: null,
    };
    await store.tx(() => {
      store.db.webhooks.push(row);
    });
    sendJson(res, 201, {
      webhook: { id: row.id, url: row.url, events: row.events, enabled: row.enabled, createdAt: row.createdAt },
      secret,
      warning: "Store this signing secret now. It is used to verify X-Tmin-Signature.",
    }, requestId);
    return true;
  }

  const m = path.match(/^\/api\/v1\/webhooks\/([\w-]+)(\/test)?$/);
  if (m) {
    const hook = store.db.webhooks.find((w) => w.id === m[1] && w.userId === user.id);
    if (!hook) {
      sendError(res, "NOT_FOUND", "Webhook not found.", undefined, requestId);
      return true;
    }
    if (method === "DELETE" && !m[2]) {
      await store.tx(() => {
        const i = store.db.webhooks.findIndex((w) => w.id === hook.id);
        if (i >= 0) store.db.webhooks.splice(i, 1);
      });
      sendJson(res, 200, { ok: true }, requestId);
      return true;
    }
    if (method === "POST" && m[2] === "/test") {
      const status = await deliver(store, hook, "webhook.test", { user: user.usernameLower });
      sendJson(res, 200, { ok: status >= 200 && status < 300, status }, requestId);
      return true;
    }
  }

  return false;
}
