# tmin — Tunnel minimal

**Private, self-hosted tunneling platform.** Expose localhost to the internet through *your own* Cloudflare Worker or Node server — permanent `/username` and custom/random `/username/<slug>` URLs (slots 1–10, admin-approved), reduced-limit 10-minute anonymous links, HTTP/2 & TCP tunnels, multi-tunnel orchestration (`multi`/`up`), built-in static server (`tmin serve`), per-route access policies & gateway resilience (circuit breaker, micro-cache, health checks), live request inspector + bookmarks + HAR export + editable replay, route collaborators, real-time `/chat` & SSE events, 2FA/TOTP, granular token scopes, signed webhooks, bandwidth quotas, dashboards, and an OpenAPI-documented REST API.

Live Cloudflare Worker deployment: **`https://tmin.ziprecovery2024-dbc.workers.dev`** (`tmin` CLI defaults to this URL when `TMIN_SERVER` is unset).

One runtime dependency: [`ws`](https://www.npmjs.com/package/ws) (zero external packages in `apps/worker`). No database server required (Cloudflare Durable Objects SQLite or durable JSON store).

## Quick start

**1. Clone and install the CLI** (Node.js ≥ 20; installs from this repo — the `tmin`
package on the npm registry is an unrelated project):

```bash
git clone https://github.com/Codeleafly/tmin.git
cd tmin
npm install
npm i -g .        # installs the global `tmin` command
tmin version
```

**2. Run your server:**

```bash
SESSION_SECRET=$(openssl rand -hex 32) ADMIN_PASSWORD='change-me-1!' npm start
# → http://localhost:8080
```

Open the web console in a browser: `/register` to request an account (new signups start `pending` and see `/pending` until approved by an admin), `/login` to sign in (with optional 2FA/TOTP),
`/dashboard` for 24h analytics/tunnels/usage/route policies & team collaborators/QR share/inspector & HAR export/webhooks/scoped API tokens/command palette (`/` or `⌘K`), `/chat` for real-time team/route chat, `/admin` to approve pending users & manage quotas/announcements/audit exports (sign in as
`ADMIN_USERNAME` — default `admin` — with your `ADMIN_PASSWORD`), and `/docs` for the mobile-responsive Material You reference.

**3. Expose something:**

```bash
# anonymous 10-minute link (no account)
tmin http 3000 --anonymous            # alias: --anon

# permanent URL, custom/random slug, HTTP/2, TCP, multi-tunnel, or static dir
tmin login                            # approve a code in the browser (OAuth-style device flow)
tmin http 3000                        # → https://<server>/<username>
tmin http 8080 --slot 2               # → /<username>/2
tmin http 4000 --slug billing         # → /<username>/billing
tmin http 5000 --random               # → /<username>/r-xxxxxxxx
tmin http2 8443                       # → local cleartext HTTP/2 (h2c)
tmin tcp 5432                         # → raw TCP tunnel (Node server)
tmin multi 3000,4000,tcp:5432         # → parallel tunnels (or `tmin init && tmin up`)
tmin serve ./dist --spa               # → static file server + tunnel
```

`tmin login` stores a revocable token (0600) in `~/.tmin/config.json`. Prefer no browser? `tmin login --token <secret>`
with a token created under Dashboard → API tokens, `tmin login --password` for a direct
username/password prompt, or set `TMIN_SERVER` / `TMIN_TOKEN` in your environment (never written to disk).
Most CLI commands accept `--json` for machine-readable output.

Prefer no global install? `npm run cli -- http 3000 --anonymous` works too.

> Termux note: Termux lacks `/usr/bin/env`. Install hooks detect this and replace the global bin symlink with a tiny `sh` wrapper that execs `node` directly — so `tmin` just works, in any shell. (Interactive Termux shells also work via `termux-exec`.)

## What's inside

| Piece | Where |
|---|---|
| Cloudflare Worker + Durable Object (`TminHub` SQLite) | `apps/worker`, `wrangler.toml` |
| Public gateway + REST API + WS control plane (Node) | `apps/server` |
| CLI (`tmin`) | `apps/cli` |
| Versioned protocol (typed frames + runtime validation) | `packages/protocol` |
| Shared rules: usernames, route parsing, quota math, errors, config | `packages/shared` |
| Web console: static pages (Tailwind CDN + JS), served at `/`, `/login`, `/register`, `/pending`, `/dashboard`, `/chat`, `/admin`, `/device`, `/docs` | `web/` |
| OpenAPI 3.0 spec at `/openapi.json` and `/api/v1/openapi.json` | built-in |
| Caddy TLS reverse-proxy example | `deployment/` |
| Replit import/run config (Run button + Publish) | `.replit`, `replit.nix` |

## Commands

```bash
npm run build           # compile TypeScript (strict)
npm run typecheck       # tsc --noEmit
npm run lint            # structural hygiene (no console.log, secrets, giant files, HTML in server src)
npm test                # full suite: unit + integration + e2e + security + CLI + device flow + features (98 tests)
npm run smoke           # boots the real binary and checks public surfaces
npm run test:unit       # fast subset
npm run test:integration
npm run test:e2e
```

## Product invariants (server-enforced, tested)

- Anonymous tunnels expire **server-side after 600s** (max 2/IP, 512 KB body cap, 900s cooldown) — reconnect with the resume token rejoins the *same* session, never extending it.
- Private registration (`REQUIRE_APPROVAL=true`): new signups wait on `/pending` (`ACCOUNT_PENDING` 403) until approved in `/admin`.
- Free accounts: **max 3 concurrent tunnels** (`TUNNEL_LIMIT_REACHED`), transactional slot allocation (`/you`, `/you/2`..`/you/10`, plus custom/random slugs `/you/<slug>`).
- Path routing only (no custom domains): works natively on `*.workers.dev` and self-hosted `PUBLIC_DOMAIN` without wildcard DNS/TLS. Browser navigation inside tunneled apps (e.g. `tunnelUrl/admin`) is routed via `Referer` + `tmin_tunnel_ctx` cookie and 3xx `Location` rewriting (use `?tmin_console=1` or visit `/admin` directly for the tmin Admin Console).
- Registered URLs are **permanent**; offline routes keep their owner and never forward to anyone else.
- Upload/download quotas (default 1 GB/day each, `FREE_*_LIMIT_BYTES`) are metered and persisted; exhausted quotas stop traffic with explicit errors.
- Admin is bootstrapped from env **once** — restarts never overwrite the password.
- API tokens are stored **hashed** (SHA-256), shown once, revocable instantly.
- Device-login codes (`tmin login`) expire after **10 minutes**, are single-use, are stored
  hashed, and only mint a token after the signed-in user approves them at `/device`.
- **Automatic 7-day retention cleanup:** Node `sweeper` and Cloudflare Worker DO `alarm()` automatically prune expired/stale transient records older than 7 days (expired anon sessions, closed tunnels, expired/revoked tokens, request logs, unpinned inspector captures, webhook deliveries, notifications, chat messages, and >7d usage buckets) while preserving active accounts, routes, active tokens, bookmarks, and pinned captures.

## Docs

- `ARCHITECTURE.md` — components, flows, state ownership, deployment topology
- `SECURITY.md` — threat model, controls, known limitations
- `DECISIONS.md` — why ws-only, JSON store, scrypt, path routing
- `TESTING.md` — test strategy, what's covered, how to verify manually
- `PLAN.md` — milestones and current status
- `AGENTS.md` — instructions for future coding-agent sessions
- `CHANGELOG.md` — user-visible changes

## License

MIT — see `LICENSE`.
