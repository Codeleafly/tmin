# PLAN.md — milestones and status

Project: **tmin** (Tunnel minimal) — self-hosted tunneling platform.
Stack: Node.js + TypeScript (strict), single runtime dep `ws`, Node built-in test runner, JSON durable store with migrations.

Legend: [x] done & verified · [~] partial · [ ] planned

## Milestone A — Foundation ✅
- [x] Monorepo (npm workspaces: apps/server, apps/cli, packages/protocol, packages/shared)
- [x] Strict TS, single build to `dist/` (no per-package builds)
- [x] Env-validated config (`packages/shared/src/config.ts`), fail-fast in production
- [x] Durable store + versioned migrations (`SCHEMA_VERSION = 7`)
- [x] Structured logger, typed error codes, lint script, docs skeleton
- Exit: `npm run build && npm test` green.

## Milestone B — Auth & data model ✅
- [x] Registration, login, logout, scrypt password hashing (memory-hard, Node builtin)
- [x] HttpOnly cookie sessions (7d), revocation, session listing
- [x] API tokens: hashed at rest, one-time secret display, expiry, last-used, revoke
- [x] Password change (revokes other sessions), reset flow (single-use, 1h; dev returns token)
- [x] Device-flow login for the CLI (`tmin login`: browser approval at `/device`; codes hashed,
      single-use, 600 s TTL, poll interval enforced) + `--token` / `--password` alternatives
- [x] Admin bootstrap from env — first start only, never overwritten on restart
- [x] Audit log with actor/target/result; auth rate limiting; generic login errors
- Exit: ownership & permissions enforced by the backend (integration + security tests).

## Milestone C — Real tunnel connection ✅
- [x] Versioned protocol (hello/register/heartbeat/reply frames), runtime validation
- [x] WebSocket control plane at `/tunnel`; outbound-only (server never dials in)
- [x] Request multiplexing via requestId, 48 KB chunks, per-request timeout/cancel
- [x] Public gateway: segment-aware router → quota gate → live registry → tunnel
- [x] CLI: `http`, `login`, `logout`, `status`, `tunnels`, `stop`, `token *`, `config *`,
      `doctor`, `account`, `usage`, `route list|release`, `version`, `update`, `--json`
- Exit: real external HTTP client reaches a real local target through the gateway (e2e test + CLI test).

## Milestone D — Stable routes & limits ✅
- [x] Permanent username routes; slots `/u`, `/u/2`, `/u/3`; transactional allocation
- [x] Free limit 3 concurrent tunnels, server-enforced with `TUNNEL_LIMIT_REACHED`
- [x] Anonymous: 1800s server-owned expiry, resume without extension, sweeper fallback,
      per-IP caps, restart recovery, status transitions (active→expired)
- [x] Byte metering (upload=request body to local; download=response body to visitor),
      hot counters flushed every 5s, persisted; quota gate fail-closed
- Exit: invariants covered by integration + e2e tests.

## Milestone E — Protocol reliability ✅
- [x] Heartbeats both directions; dead-connection detection; sweeper stale cleanup
- [x] CLI reconnect with exponential backoff + jitter; same-route re-registration
- [x] WebSocket bridging (public ⇄ tunnel ⇄ local) with frame/lifetime caps + early-frame buffering
- [x] Timeouts (request 30s default), upstream-unavailable/offline pages, 504s
- [x] Graceful shutdown: drain window, tunnel shutdown frames, `SIGTERM`/`SIGINT`
- Exit: concurrent-request and failure behavior verified (e2e + cli.test).

## Milestone F — Public interfaces ✅
- [x] REST API v1 under `/api/v1` (auth, me, tokens, tunnels, routes, sessions, admin)
- [x] OpenAPI 3.0 generated from `ROUTE_TABLE`; served at `/openapi.json`; sync test
- [x] Static web console in `web/` (Tailwind CDN + plain JS, no build step, mobile-first):
      landing, login, register, **dashboard** (overview/tunnels/usage/routes/tokens/sessions/security)
- [x] **Admin panel** (`/admin`): users, status, quotas, tunnels, anon sessions, audit, maintenance, health
- [x] Device approval page (`/device`) + interactive docs site (`/docs`) covering every documented topic
- Exit: full product usable without touching DB rows (verified via API/UI code paths + smoke).

## Milestone G — Hardening & operations ✅ (single-server scope)
- [x] Security tests: cross-user access, admin boundaries, token revocation, reserved names,
      encoded-path abuse, malformed/oversized frames, maintenance fail-closed
- [x] Rate limits (auth/api/public), bounded bodies/frames/queues, redaction
- [x] Metrics endpoint, health/ready, structured logs with request IDs
- [x] Caddy TLS reverse-proxy example (`deployment/Caddyfile`); `.env.example`
- [x] CI workflow (install → build → typecheck → lint → test)
- Exit: `npm run smoke` boots the real binary and passes all surface checks.

## Milestone H — Advanced & Wave 1/2
- [x] Per-route access policies (basic auth / bearer / IP allowlist / share tokens) + IP denylist + brute-force cooldown
- [x] Request inspector (opt-in, redacted, retention-limited, bookmarks, pinning, HAR 1.2 export, editable replay + diff)
- [x] Webhook notifications (`HMAC-SHA256` signed, delivery logs + retry) & per-tunnel custom headers
- [x] Persisted admin quota edits (`settings.quotas`) + Cloudflare Workers + DO SQLite deployment (`apps/worker`, `wrangler.toml`)
- [x] Private registration approval gate (`/pending` + `/admin` approve/reject + bulk approve) + reduced anonymous limits
- [x] Custom & random route slugs (`--slug`, `--random`), slots `1..10`, and `tunnelUrl/admin` browser-navigation context routing
- [x] Route collaborators (`viewer`/`operator`/`admin`), real-time multi-room `/chat` (`tmin chat`) & SSE stream, global announcements, notifications
- [x] Gateway resilience (circuit breaker, GET/HEAD micro-cache, health checks, rate limits, method/UA/geo/query filters) + 24h analytics
- [x] 2FA/TOTP, granular token scopes + rotation, `tmin http2`, `tmin tcp` (Node server), `tmin multi`/`init`/`up`, `tmin serve`, `tmin update`, `tmin top`/`diff`/`share`/`whoami`/`logs -f`
- [ ] Multi-instance mode (Postgres + Redis pub/sub to reach live tunnels)
- [ ] Email delivery for verification/reset (currently non-prod reset token + admin reset)

*(Note: Custom domains are permanently excluded — `tmin` operates on path routing over `*.workers.dev` and self-hosted `PUBLIC_DOMAIN`.)*

## Current status

All automated suites green: **98 tests / 29 suites**, `lint OK`, `smoke ALL CHECKS PASSED`, and Cloudflare Worker live at `https://tmin.ziprecovery2024-dbc.workers.dev`.
Unverified in this environment: real Let's Encrypt issuance, multi-instance mode (not implemented), Playwright browser tests (not present — the `web/` console is static REST clients, exercised via API tests, static-analysis checks and smoke).

## Next priorities (ordered)

1. Multi-instance design spike (Postgres + pub/sub) when horizontal Node scaling is needed.
2. Optional outbound email provider adapter for password resets.
