# CHANGELOG.md — user-visible changes

## [1.0.1] — Wave 1 & 2 Platform Upgrades, Full Audit & Parity Release

### Routing, Slugs & Tunnel Browser Context
- **Custom & random route slugs:** `tmin http <port> --slug <name>` / `--random` (`r-xxxxxxxx`) and `POST /api/v1/routes` / `PATCH /api/v1/routes/:id/policy` across slots `1..10`, using segment-aware `resolveUserRoute` (`/<username>/<slug>`).
- **Browser-navigation routing fix (`tunnelUrl/admin`):** Canonicalizes bare tunnel roots (`/alice` → `/alice/`), sets an HttpOnly `tmin_tunnel_ctx` cookie, rewrites root-relative 3xx `Location` redirects, and forwards same-origin Referer navigations like `/admin` into the tunneled app (`?tmin_console=1` or direct `/admin` opens the tmin Admin Console).
- **Permanent path-routing scope:** Custom domains are permanently excluded; `tmin` runs on path routing over Cloudflare Workers Free tier (`*.workers.dev`) and self-hosted `PUBLIC_DOMAIN`.

### Security, Auth & Token Controls
- **Two-factor authentication (TOTP 2FA):** RFC 6238 HMAC-SHA1 setup, verification, login challenge (`TOTP_REQUIRED` 401), and disable endpoints (`/api/v1/auth/totp/*`) in both Node and Cloudflare Worker DO, wired into `/dashboard` and `/login`.
- **Granular token scopes & rotation:** API tokens support `tunnel`, `api`, `read`, and `admin` scopes plus secret rotation (`POST /api/v1/tokens/:id/rotate`, `tmin token rotate`).
- **Policy hardening:** Route IP `denylist`, 30-second brute-force cooldown after 5 failed auth attempts (`429 RATE_LIMITED`), and per-route `redactHeaders` for the request inspector.

### Gateway Resilience, Collaborators, Analytics & Realtime
- **Gateway resilience & filtering:** Per-route rate limits, `maxBodyBytes`, `timeoutMs`, `allowedMethods`, `blockedUserAgents`, `allowedCountries`, `addQuery`/`stripQuery`, `rewritePrefix`, `removeHeaders`, CORS preflight & headers, mock responses, custom `offlineTitle`/`offlineMessage`, circuit breaker + reset, bounded LRU GET/HEAD micro-cache + purge, and upstream health checks (`/health-check` + sweeper probes).
- **Collaborators & Real-Time Chat:** Route collaborators (`viewer`, `operator`, `admin`) with RBAC; multi-room WebSocket + REST team/route chat at `/chat` (`/api/v1/chat/*`, `tmin chat`), live SSE stream (`/api/v1/events/stream`), global announcements (`/api/v1/announcement`), and in-app notification inbox (`/api/v1/me/notifications*`).
- **24h Analytics & Inspector upgrades:** Time-series hourly buckets, status classes, and p50/p95 latency (`/api/v1/me/analytics`, `/api/v1/admin/analytics`); inspector search (`?q=&status=`), pinning, saved bookmarks, HAR 1.2 export, and editable replay with response diff; webhook delivery logs & retry.

### CLI, Web Console & Parity Fixes
- **New CLI capabilities:** `tmin http2` (cleartext h2c), `tmin tcp` (raw TCP tunnels on Node), `tmin multi` / `init` / `up`, `tmin serve <dir> [--spa]`, `tmin top`, `tmin diff`, `tmin share`, `tmin logs --follow`, `tmin inspect`, `tmin replay` (overrides), `tmin webhook`, `tmin whoami`, `tmin config list|get|set|unset`, `tmin doctor --deep`, `tmin completion <bash|zsh|fish>`, `tmin update [--check]`.
- **Web console upgrades:** Pure-JS QR SVG share modal (`web/assets/qr.js`), command palette (`/` / `⌘K`), keyboard shortcuts (`?`), notification bell, 24h analytics charts, `/chat` UI, and `/admin` bulk approve + audit CSV/JSON export (`SCHEMA_VERSION = 7`).
- **Audit fixes (Agent 4):** Fixed duplicated `SYSTEM_PREFIXES` block inside `apps/worker/src/index.ts` `/api/` handler so all Worker DO API routes respond properly; fixed deleted-route null dereference in `apps/worker/src/api-analytics.ts` bookmark creation; aligned Worker HAR export with collaborator permissions; added automatic **7-day retention pruning** (`pruneTransientRetention` across Node `sweepOnce()` and Worker DO `pruneRetention()` + 6h `alarm()`) to purge >7d expired anon sessions, closed tunnels, expired/revoked tokens, request logs, unpinned inspector entries, deliveries, notifications, chat messages, and old usage buckets; fixed `tmin chat` error frame `message` display; updated `scripts/smoke.js` and added `TminHub` DO & 7-day retention unit tests; synced all docs and bumped version to `1.0.1`.

## 1.0.0 — Cloudflare Workers, Private Mode & Production Release

### Cloudflare Workers & Private Mode
- Added `apps/worker` + `wrangler.toml`: Cloudflare Worker + `TminHub` SQLite Durable Object + `[assets]` (`web/`) with zero external npm dependencies, live at `https://tmin.ziprecovery2024-dbc.workers.dev`.
- Private registration gate (`REQUIRE_APPROVAL=true`): new signups enter `pending`, see `/pending` until approved in `/admin`, and receive `403 ACCOUNT_PENDING` on tokens, routes, device verify, and tunnels.
- Reduced anonymous defaults (`ANONYMOUS_TUNNEL_TTL_SECONDS=600`, `ANONYMOUS_MAX_PER_IP=2`, `ANONYMOUS_ABUSE_BLOCK_SECONDS=900`, `ANONYMOUS_MAX_BODY_BYTES=524288`).
- Implemented per-route access policies (`public`, `basic`, `bearer`, `ip_allowlist`, `share_token`) + custom headers, opt-in Request Inspector + live replay, signed webhooks (`HMAC-SHA256`), and persisted admin quota edits (`SCHEMA_VERSION = 5`).
- Upgraded the web console (`/`, `/login`, `/register`, `/pending`, `/dashboard`, `/admin`, `/device`, `/docs`, `offline.html`) to a mobile-responsive Material You design; 72 automated tests + 20 smoke checks passing.

## 0.1.0 — initial release

### Server
- Public gateway with segment-aware path routing: `/<username>`, `/<username>/2`, `/<username>/3` (permanent, account-owned).
- WebSocket tunnel control plane (`/tunnel`, outbound-only) with versioned, runtime-validated protocol frames, heartbeats, timeouts, cancellation, per-tunnel concurrency limits.
- HTTP + WebSocket forwarding: all standard methods, streaming bodies (48 KB chunks), cookies/redirects/status codes preserved, bounded buffers, backpressure.
- Accounts: registration, login (HttpOnly cookies), password change/reset, revocation; scrypt password hashing.
- API tokens: created once-visible, SHA-256 hashed at rest, optional expiry, revocable instantly.
- Anonymous tunnels: 1800-second server-enforced expiry, resume without extension, per-IP caps, sweeper + restart recovery.
- Free plan: 3 concurrent tunnels (`TUNNEL_LIMIT_REACHED`), transactional slot allocation, 1 GB/day upload + download quotas by default (configurable), usage warnings and explicit quota errors.
- Admin: env bootstrap (first start only), user management, renames, quotas, tunnel termination, anonymous session inspection, audit logs, maintenance mode, health/metrics.
- REST API v1 + generated OpenAPI at `/openapi.json`; dashboard, admin panel, and interactive docs site included.

### CLI (`tmin`)
- `http`, `login`, `logout`, `status`, `tunnels`, `stop`, `token create|list|revoke`, `account`, `usage`, `route list|release`, `config set|show`, `doctor`, `version`, `update`, `--json` mode.
- Exponential backoff + jitter reconnect that keeps the same route; anonymous countdown display; secret-safe config (0600) and redacted output; clean Ctrl+C.
- `npm i -g .` from the repo root installs the global `tmin` command (auto-builds when needed); on Termux (no `/usr/bin/env`) install hooks create sh wrappers so it works in any shell.

### Operations
- Caddy TLS reverse-proxy example (`deployment/Caddyfile`); `.env.example` with every knob documented; CI workflow; smoke script.
- 50 automated tests (unit, integration, e2e with real sockets, security, CLI subprocess, OpenAPI sync).

### Networking (unreleased)
- Bind address is now explicit: `HOST` env (default `0.0.0.0` — all interfaces) is passed to `server.listen`, so the server is reachable from LAN/reverse proxies/proxied platforms by default; `HOST=127.0.0.1` restricts it. Documented in `.env.example`.
- On platforms that inject a public domain, `PUBLIC_DOMAIN`/`PUBLIC_BASE_URL` are auto-derived from `REPLIT_DOMAINS` (or `REPLIT_DEV_DOMAIN`) when not set explicitly, so generated tunnel URLs use the platform URL (e.g. `https://<app>.replit.app`) instead of `localhost`. Explicit env always wins.

### Replit deployment (unreleased)
- Replit import config (`.replit`, `replit.nix`): importing the repo sets up the Run button (Node 20 module, install + build, server on port 8080 mapped to 80, `TRUST_PROXY=true` because traffic arrives through Replit's proxy) and the Publish command (`npm install && npm run build` / `TRUST_PROXY=true npm start`). Public URLs derive from `REPLIT_DOMAINS`. Provided as-is; not executed on Replit in the authoring environment.

### Fixes (unreleased)
- Dashboard tunnel list and admin user list inline scripts had syntax errors (Stop/Suspend buttons and the whole page script never ran). Both are fixed and covered by a page-script parse test.
- HTML pages are now served with `content-type: text/html`, `no-store` and a restrictive Content-Security-Policy via the shared `sendHtml` helper.
- Expired anonymous URLs now answer `410 Gone` with code `ANON_EXPIRED` (docs always said 410; the server used to return 404). Unknown anonymous paths stay 404.
- `MAINTENANCE_MODE=true` env now actually enables maintenance mode at boot (previously only the admin toggle worked).
- `ANONYMOUS_ABUSE_BLOCK_SECONDS` is now enforced: an IP that hits the anonymous per-IP limit is refused for the cooldown window.
- `x-forwarded-proto` forwarded to local apps reflects the real hop (`http` unless `TRUST_PROXY=true` with an inbound header) instead of a hardcoded `https`; `x-forwarded-for` respects `TRUST_PROXY`.
- WebSocket bridge: a tunnel-side failure now closes the pending public socket instead of leaving it open until the lifetime cap.
- `quotaRemaining` handles mixed limits correctly (unlimited upload no longer hides a finite download limit and vice versa).
- `ready` is now a reserved username/system prefix (`/ready` can never be shadowed by a tunnel).
- Heartbeat frames with `NaN`/`Infinity` timestamps are rejected by protocol validation.
- Stale anonymous resume secrets are pruned instead of growing forever; resume-token map entries for other servers are no longer overwritten by the CLI.
- CLI `--help --json` lists all commands; `tmin login` records the canonical username from the server; anonymous TTL messages no longer hardcode 30 minutes.

### Web console + device-flow login (unreleased)
- New static web console in `web/` (Tailwind CDN + plain JS, mobile-first, dark theme): landing
  (`/`), login (`/login`), register (`/register`), dashboard (`/dashboard` — tunnels, usage,
  API tokens with one-time secret dialog, sessions, password change), admin (`/admin` — users,
  tunnels, anonymous sessions, quotas, audit log, maintenance), device approval (`/device`) and
  docs (`/docs`). Served by the server; template placeholders inject the public base URL,
  anonymous TTL and version. No build step; assets live in `web/assets/`.
- CLI `tmin login` now defaults to an OAuth-style device flow: the CLI prints a short code
  (`XXXX-XXXX`), you approve it in the browser at `/device`, and the CLI stores a revocable
  token. `tmin login --token <secret>` uses an existing token (e.g. created in the dashboard);
  `tmin login --password` keeps the previous interactive prompt. `--no-browser` prints the URL
  without trying to open one.
- New API endpoints: `POST /api/v1/auth/device/authorize`, `POST /api/v1/auth/device/token`
  (poll; `AUTHORIZATION_PENDING`/`SLOW_DOWN`/`ACCESS_DENIED`/`DEVICE_CODE_EXPIRED`), and
  `POST /api/v1/auth/device/verify` (`check|approve|deny`, session-authenticated). Codes expire
  after 600s, are single-use, stored only as hashes, and mint exactly one bearer token; approvals
  and denials are audited.
- `device` and `register` are reserved system routes (no tunnel can shadow them).
- The npm package now ships `web/`.
- The gateway's "Route offline" 502 page is now `web/offline.html` (Tailwind-styled, mobile-responsive)
  served through the static layer with the route path HTML-escaped. No HTML strings are generated
  inside `apps/server` anymore; if `web/` is unavailable the route falls back to a JSON
  `ROUTE_OFFLINE` error.

### Documentation & `/docs` UI (unreleased)
- Redesigned `/docs` (`web/docs.html`) with Tailwind CSS CDN using a Material You (MD3) tonal design, Light/Dark theme toggle, live search (`/` shortcut), filterable REST API endpoint table (all 45 routes), complete CLI reference (`--target-host`, `--anon`, `--json`, `TMIN_SERVER`, `TMIN_TOKEN`), full environment variable table, and error-code reference.
- Audited and fixed doc/comment mismatches: clarified that `change-password` revokes other browser sessions (while `reset-password` revokes both sessions and API tokens) in `web/dashboard.html`, updated `deployment/Caddyfile` from the removed `tmin:8080` Docker hostname to `127.0.0.1:8080`, fixed `db/store.ts` and `DECISIONS.md` stale references (`docs/migrations-postgres.md` and migration comment `v1 -> v4`), and documented `TMIN_SERVER`/`TMIN_TOKEN` in `.env.example` and `README.md`.

### Known at release
- Single-server mode only; custom domains, per-route access policies, request inspector, email delivery, TCP tunnels: planned (see PLAN.md Milestone H).
- Deployment examples (Caddy config, CI) are provided as-is; the Caddyfile was not executed in the authoring environment.
