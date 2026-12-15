/**
 * Signed Webhooks API + bounded async dispatcher with SSRF private-IP guard.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import { createHmac, randomBytes } from "node:crypto";
import { isRecord, newId, str, type AppConfig } from "../../../../packages/shared/src/index";
import type { Store, WebhookRow, WebhookDeliveryRow } from "../db/store";
import { sendJson, sendError, readJsonBody } from "../http";
import { resolveAuth, requireActiveUser, requireScope } from "../auth/context";
import { logger } from "../logger";

export const WEBHOOK_EVENTS = new Set([
  "tunnel.online",
  "tunnel.offline",
  "quota.exceeded",
  "quota.warning",
  "route.policy_denied",
  "route.updated",
  "circuit.opened",
  "health.down",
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

function recordDelivery(
  store: Store,
  hook: WebhookRow,
  event: string,
  payload: Record<string, unknown>,
  status: number,
  latencyMs: number,
  error: string | null,
): WebhookDeliveryRow {
  const row: WebhookDeliveryRow = {
    id: newId("whd"),
    webhookId: hook.id,
    userId: hook.userId,
    event,
    payload,
    status,
    latencyMs,
    error,
    at: Date.now(),
  };
  store.db.webhookDeliveries.push(row);
  // Keep up to 20 entries per webhook and 500 globally.
  const perHook = store.db.webhookDeliveries.filter((d) => d.webhookId === hook.id);
  if (perHook.length > 20) {
    const dropIds = new Set(perHook.slice(0, perHook.length - 20).map((d) => d.id));
    store.db.webhookDeliveries = store.db.webhookDeliveries.filter((d) => !dropIds.has(d.id));
  }
  if (store.db.webhookDeliveries.length > 500) {
    store.db.webhookDeliveries.splice(0, store.db.webhookDeliveries.length - 500);
  }
  hook.lastDeliveryAt = row.at;
  hook.lastStatus = status;
  store.markDirty();
  return row;
}

async function deliver(
  store: Store,
  hook: WebhookRow,
  event: string,
  payload: Record<string, unknown>,
): Promise<{ status: number; delivery: WebhookDeliveryRow }> {
  const started = Date.now();
  const body = JSON.stringify({ event, at: started, data: payload });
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
    const errText = res.status >= 400 ? `HTTP ${res.status}` : null;
    const delivery = recordDelivery(store, hook, event, payload, res.status, Date.now() - started, errText);
    return { status: res.status, delivery };
  } catch (e) {
    const delivery = recordDelivery(store, hook, event, payload, 0, Date.now() - started, String(e).slice(0, 200));
    logger.debug("webhook delivery failed", { hookId: hook.id, err: String(e) });
    return { status: 0, delivery };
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
    requireScope(ctx, method === "GET" ? "read" : "api");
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

  const mRetry = path.match(/^\/api\/v1\/webhooks\/([\w-]+)\/deliveries\/([\w-]+)\/retry$/);
  if (mRetry && method === "POST") {
    const hook = store.db.webhooks.find((w) => w.id === mRetry[1] && w.userId === user.id);
    if (!hook) {
      sendError(res, "NOT_FOUND", "Webhook not found.", undefined, requestId);
      return true;
    }
    const orig = store.db.webhookDeliveries.find((d) => d.id === mRetry[2] && d.webhookId === hook.id);
    if (!orig) {
      sendError(res, "NOT_FOUND", "Webhook delivery not found.", undefined, requestId);
      return true;
    }
    const out = await deliver(store, hook, orig.event, orig.payload);
    sendJson(res, 200, { ok: out.status >= 200 && out.status < 300, status: out.status, delivery: out.delivery }, requestId);
    return true;
  }

  const mDeliv = path.match(/^\/api\/v1\/webhooks\/([\w-]+)\/deliveries$/);
  if (mDeliv && method === "GET") {
    const hook = store.db.webhooks.find((w) => w.id === mDeliv[1] && w.userId === user.id);
    if (!hook) {
      sendError(res, "NOT_FOUND", "Webhook not found.", undefined, requestId);
      return true;
    }
    const deliveries = store.db.webhookDeliveries
      .filter((d) => d.webhookId === hook.id)
      .slice()
      .sort((a, b) => b.at - a.at)
      .slice(0, 20);
    sendJson(res, 200, { deliveries }, requestId);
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
        store.db.webhookDeliveries = store.db.webhookDeliveries.filter((d) => d.webhookId !== hook.id);
      });
      sendJson(res, 200, { ok: true }, requestId);
      return true;
    }
    if (method === "POST" && m[2] === "/test") {
      const out = await deliver(store, hook, "webhook.test", { user: user.usernameLower });
      sendJson(res, 200, { ok: out.status >= 200 && out.status < 300, status: out.status, delivery: out.delivery }, requestId);
      return true;
    }
  }

  return false;
}
