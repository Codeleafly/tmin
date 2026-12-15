# ARCHITECTURE.md — tmin (Tunnel minimal)

## Components

```
┌─────────────┐   HTTPS    ┌───────────────────────── tmin server (one Node process) ─────────────────────────┐
│   Browser   │──────────▶ │  Caddy/Ingress (TLS)  →  index.ts router                                      │
│  or API     │            │     ├─ /api/v1/*            REST API (auth, device flow, me, tokens, tunnels,   │
│   client    │            │     │                                          routes, admin)                │
│             │            │     ├─ / /login /register /dashboard /admin /device /docs  static `web/`    │
│             │            │     │  /assets/*  (Tailwind CDN + plain JS, no build step)                    │
│             │            │     ├─ /openapi.json                                                       │
└─────────────┘            │     └─ /<username>[/2|/3]    public gateway → quota gate → live registry      │
                           │                                    │ (correlation-id multiplexing)          │
                           │  ws://.../tunnel  ◀── control plane┘                                        │
                           │  db/store.ts (JSON, atomic writes, migrations)   usage.ts (hot byte counters)│
                           │  sweeper.ts (anon expiry, stale tunnels, retention)                          │
                           └──────────────────────────────────────────────────────────────────────────────┘
                                     ▲ outbound WebSocket (CLI dials server; server never dials client)
                           ┌─────────┴──────────┐
                           │  tmin CLI       │  HTTP/WS forwarding
                           │  forward.ts         │──────────▶  local app (127.0.0.1:PORT)
                           └────────────────────┘
```

## Request flow (public HTTP)

1. TLS terminates at Caddy; plain HTTP reaches the server.
2. Router (`index.ts`) reserves system prefixes (`api/admin/dashboard/docs/device/login/register/...`) — they can never be tunnel paths.
3. `gateway/router.ts` parses the path **segment-aware** (`packages/shared/src/routes.ts`): `/<username>[/slot][/rest?query]`. `"/myapp2"` is a different username than `"/myapp"`; `%2f` decoding is single-pass.
4. Owner lookup: DB route row (`usernameLower + slot`) → owner account (status checked). Anonymous paths (`/a-…`) resolve against `anonSessions` with authoritative `expiresAt`.
5. Quota gate (fail-closed): daily upload/download totals vs. limits (admins uncapped).
6. Live registry (`tunnels/registry.ts`) returns the in-memory tunnel **only if a WS is connected**. No live tunnel ⇒ offline page (502, served from `web/offline.html` via `serveOffline()`) — never a different account's app.
7. Body read bounded (`MAX_BODY_BYTES`, 10 MiB default; CLI `forward.ts` also caps reassembly at 10 MiB) → `dispatchToTunnel()` frames: `request_head` + `request_chunk*` (48 KB, base64). Per-tunnel concurrency cap (`MAX_CONCURRENT_PER_TUNNEL`, default 50) and request timeout apply.
8. CLI reassembles, re-frames deterministically (`content-length` recomputed), calls local app, streams back `response_head/chunk*/end`.
9. Server completes the public response, meters bytes, writes a request-log row (bounded).

WebSocket: `/tunnel` = CLI control plane. Public WS upgrades on tunnel paths are bridged: token frames through the same tunnel socket (`request_head{wsUpgrade}` → `ws_opened/ws_frame*/ws_closed`), with frame-size cap, lifetime cap, early-frame buffering on the CLI side, and cancellation.

## Web console (`web/`)

Static pages under `web/` (Tailwind CDN + plain JS, no build step) are served by `apps/server/src/web/static.ts` (and Cloudflare `[assets]` in `apps/worker/src/index.ts`): `/` → `index.html`, plus `/login`, `/register`, `/pending`, `/dashboard`, `/chat`, `/admin`, `/device`, `/docs` and `/assets/*` (CSS/JS, cached 300 s). The gateway's 502 offline page is `web/offline.html` (not a route; rendered per request with `serveOffline()`), falling back to a JSON `ROUTE_OFFLINE` error if `web/` is missing. `TMIN_WEB_DIR` overrides the location (default: the repo `web/` next to `dist/`). HTML is rendered with `{{baseUrl}}`, `{{anonTtlSeconds}}`, `{{anonTtlMinutes}}`, `{{version}}` placeholders (plus `{{routePath}}` and `{{offlineTitle}}` for the offline page, HTML-escaped) and sent with `PAGE_CSP` (allows the Tailwind CDN; no inline event handlers). Pages are pure REST API clients — all authorization stays server-side, and no HTML is generated inside `apps/server`.

Device login (`tmin login`): the CLI calls `/api/v1/auth/device/authorize` (receives `device_code` + a short user code) and prints the approval URL; the user signs in and approves at `/device`; the CLI polls `/api/v1/auth/device/token` every 5 s and receives a bearer token exactly once. Codes expire after 600 s and are stored hashed (`db.deviceAuths`).

## State ownership (single source of truth)

| State | Owner | Durability |
|---|---|---|
| Accounts, usernames, roles | `db.users` | durable |
| **Route ownership** (username+slot → user) | `db.routes` | durable |
| Live reachability (who is connected now) | in-memory registry | ephemeral by design; reconciled at boot (`recoverAfterRestart` marks old rows closed) |
| Anonymous sessions + expiry | `db.anonSessions` (server sets `expiresAt`; sweeper enforces) | durable |
| Byte usage | hot counters in `usage.ts`, flushed to `db.usage` (5s) | durable after flush |
| Sessions / tokens | `db.sessions`, `db.tokens` (hashes only) | durable |
| Audit, request logs | `db.audit`, `db.requestLogs` | durable, retention-pruned |
| Admin global quota edits | `db.settings.quotas` / DO SQLite | **persisted** across restarts |
| Collaborators, inspector, bookmarks, webhooks, deliveries, notifications, chat, announcements | `db.routes`, `db.inspector`, `db.bookmarks`, `db.webhooks`, `db.webhookDeliveries`, `db.notifications`, `db.chatMessages`, `db.settings.announcement` | durable (DO SQLite on Cloudflare; JSON on Node) |

A DB tunnel row saying `connected` is never trusted — `status: "stale"` is displayed when the socket is gone.

## Storage & migrations

`db/store.ts`: `SCHEMA_VERSION = 7`, sequential migrations in `migrate()` (v1 normalize users, v2 per-user limits + token prefixes, v3 anon sessions + tunnel metadata, v4 device-authorization codes, v5 inspector/webhooks/persisted quotas, v6 chat/announcement/2FA/route controls, v7 bookmarks/webhook deliveries/notifications/collaborators/resilience). Writes are atomic (`tmp` + rename). Transactions serialize via an in-process promise chain (`store.tx`) — this is what makes concurrent slot allocation safe. On Cloudflare Workers, `apps/worker/src/db.ts` persists the same v7 state inside the single-threaded `TminHub` Durable Object's SQLite `tmin_state` table. Both runtimes run shared **automatic 7-day transient retention pruning** (`pruneTransientRetention` in `packages/shared/src/retention.ts`, invoked by Node `sweeper.ts` and Cloudflare Worker DO `alarm()` every 6h) to delete expired/stale logs, closed tunnels, expired anon sessions, revoked/expired tokens, notifications, chat history, deliveries, unpinned inspector entries, and old usage buckets while keeping active accounts, routes, active tokens, bookmarks, and pinned captures intact.

**New runtime modules:**
- Gateway: `apps/server/src/gateway/policy.ts`, `routeControls.ts`, `resilience.ts` (circuit breaker, LRU GET/HEAD micro-cache, filtering, query transforms), `wsUpgrade.ts`, and `packages/shared/src/tunnelContext.ts` (tunnel browser navigation/Referer/cookie routing).
- APIs & auth: `apps/server/src/auth/totp.ts` (+ `packages/shared/src/totp.ts`), `api/collaborators.ts`, `api/analytics.ts` (+ `packages/shared/src/analytics.ts`), `api/notifications.ts`, `api/chat.ts`, `api/events.ts`, `api/routeSettings.ts`, `tunnels/tcp.ts`.
- Worker parity: `apps/worker/src/index.ts`, `api-auth.ts`, `api-resources.ts`, `api-admin.ts`, `api-analytics.ts`, `api-chat.ts`, `tunnel.ts`, `policy.ts`, `resilience.ts`, `route-controls.ts`, `totp.ts`.

**Restart behavior:** live sockets die; on boot, `recoverAfterRestart()` marks `connected` tunnel rows `closed` and stale anon sessions `expired`. Registered users simply reconnect (`tmin http …`) and re-assert the same route rows. Anonymous resume keys are process-local, so a resume after restart fails cleanly (`ANON_EXPIRED` path) while the session row remains correctly expired.

## Deployment topology

- **Single-server mode (supported):** one app instance + persistent volume for `data/`. No Redis/DB server needed. Caddy terminates TLS and proxies HTTP+WS.
- **Multi-instance mode (planned, NOT implemented):** requires replacing the JSON store with Postgres and adding cross-instance delivery (pub/sub) so a request landing on gateway A can reach a tunnel held by instance B. Until that exists, do not run more than one gateway instance — the live registry is process-local and requests for tunnels on another instance would 404/502.

Scale limits (per process): public gateway + control plane share one event loop; tune `MAX_CONCURRENT_PER_TUNNEL`, `MAX_BODY_BYTES`, `RATE_PUBLIC_PER_MIN` for your workload. Byte metering uses in-memory hot counters specifically to avoid per-chunk persistence writes.

## Sub-path semantics & browser navigation

A tunnel at `/alice` (or `/alice/<slug>`) receives `/alice/api/users` as `/api/users` at the local app (path prefix stripped). For browser navigations (`Accept: text/html` or `Sec-Fetch-Mode: navigate`), `packages/shared/src/tunnelContext.ts` canonicalizes bare tunnel roots (`/alice` → `/alice/`), sets an HttpOnly `tmin_tunnel_ctx` cookie, rewrites root-relative 3xx `Location` redirects, and redirects same-origin Referer navigations like `/admin` back to `/alice/admin` (bypass with `?tmin_console=1` or by visiting `/admin` directly).
