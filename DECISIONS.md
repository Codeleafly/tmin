# DECISIONS.md — architectural decision records

## ADR-1: `ws` as the only runtime dependency (no Fastify/Prisma/Zod/Next.js)
**Context:** The brief suggested Fastify + Postgres + Prisma + Zod + Next.js; the owner's constraint: tiny install (~3 MB), light data budget, "ws only".
**Decision:** Node `http`/`crypto` builtins + `ws` 8.x. Validation is hand-written but centralized (`packages/shared/src/validate.ts`, `packages/protocol/src/validate.ts`); errors/types are shared TS code.
**Consequences:** Zero native builds, installs in seconds, runs on Termux. Trade-off: no ORM/migration tool — we wrote a 200-line store with migrations (still fully tested). If the project later needs multi-instance, the store interface is the seam to swap for Postgres.

## ADR-2: Durable JSON store with sequential migrations instead of Postgres
**Context:** Single-server mode is the stated goal; Postgres would add infra weight with no benefit at this stage.
**Decision:** One JSON document (`DATA_DIR/tmin.json`), atomic writes (`tmp`+rename), in-process serialized transactions, `SCHEMA_VERSION=7` with forward migrations (plus `TminHub` DO SQLite `tmin_state` on Cloudflare Workers).
**Consequences:** All invariants (unique username, slot allocation, collaborators, quotas) enforced in the same process/DO — race-free for a single instance. Multi-instance Postgres + pub/sub remains planned in `PLAN.md` (Milestone H).

## ADR-3: scrypt instead of Argon2id
**Context:** Brief recommends Argon2id; Argon2 requires native compilation (`argon2` npm) — breaks the tiny-install constraint and adds build risk.
**Decision:** scrypt (N=16384, r=8, p=1, 64-byte output) via `node:crypto`, stored as `scrypt$v1$salt$hash`.
**Consequences:** Memory-hard, constant-time verify, zero deps. Argon2 migration is possible later: the versioned hash prefix allows dual-verify.

## ADR-4: Path-based permanent URLs (`/<username>[/slot]`), not subdomains
**Context:** Subdomain routing needs wildcard DNS + wildcard TLS (unavailable on Cloudflare Workers Free tier `*.workers.dev`); path routing works with a plain server IP, `*.workers.dev`, and one certificate.
**Decision:** Segment-aware path router (`/<username>`, `/<username>/<slot>`, `/<username>/<slug>`). Usernames are lowercase-unique and system prefixes are reserved; `a-` prefix reserved for anonymous tokens. **Custom domains are permanently excluded.**
**Consequences:** One cert / `*.workers.dev` covers everything; browser-navigation context (`packages/shared/src/tunnelContext.ts`) canonicalizes tunnel roots, rewrites root-relative 3xx `Location` redirects, and routes same-origin Referer navigations like `tunnelUrl/admin` into the tunneled app (while `?tmin_console=1` or direct `/admin` opens the tmin Admin Console).

## ADR-5: Anonymous sessions keyed by DB row; resume token never extends expiry
**Context:** Requirement: 1800s anonymous TTL, reconnect must not reset it, sweeper as fallback only.
**Decision:** `anonSessions` row holds `expiresAt` set at hello. Resume token (process-local map hash→session) rejoins the same row; gateway checks `expiresAt` at admission; sweeper enforces periodically; restart marks stale sessions expired.
**Consequences:** TTL is authoritative even if the CLI is modified. Resume-through-restart is sacrificed for simplicity (documented; fails cleanly).

## ADR-6: Byte accounting convention
**Decision:** upload = request-body bytes public→local; download = response-body bytes local→public. Headers/TLS/control frames excluded. Implemented once in `usage.ts`, surfaced identically in CLI, dashboard, API.
**Why:** Ambiguity is the main quota-support failure mode; one sentence defines it everywhere.

## ADR-7: WebSocket multiplexing with explicit chunking
**Context:** One WS per CLI process; many concurrent public requests.
**Decision:** `requestId` correlation; bodies stream in 48 KB base64 chunks; per-tunnel in-flight cap; 30 s default timeout; cancellation frames. No unbounded queues — public WS frames buffer at most 256 frames / 1 MiB while the local socket connects.
**Consequences:** Deterministic memory bounds; base64 costs ~33% overhead on the wire (acceptable for tunnels over TLS; documented).

## ADR-8: Static `web/` pages (Tailwind CDN) instead of Next.js
**Context:** Brief suggests Next.js; constraint says light and no frameworks.
**Decision:** Plain HTML/CSS/vanilla-JS pages live in `web/` (no build step) and are served by `apps/server/src/web/static.ts` (`/`, `/login`, `/register`, `/dashboard`, `/admin`, `/device`, `/docs`, `/assets/*`). Styling uses the Tailwind CDN, allowed by a dedicated `PAGE_CSP`; pages are pure clients of the documented REST API. Server-side template placeholders inject base URL / anon TTL / version.
**Consequences:** No build step, no node_modules growth, and the UI ships in the npm package (`files: ["web"]`). Trade-off: pages need network access to the Tailwind CDN (acceptable; no JS framework). All authorization stays server-side; the UI can never weaken a server check.

## ADR-9: Admin bootstrap semantics
**Decision:** `ADMIN_USERNAME/PASSWORD/EMAIL` creates the admin **only when no admin exists**. Restarts never touch the password. Rotation = admin reset via `/api/v1/admin/users/:id/reset-password` (or, for lockout, edit the user record offline while server is stopped — documented procedure).
**Why:** The brief explicitly forbids overwriting credentials on restart.

## ADR-10: Port 0 + module-cache isolation for tests
**Decision:** Tests boot the real server (`start()`) on an ephemeral port with a temp `DATA_DIR` and cleared module cache, so every suite gets fresh in-memory registries and hot counters while exercising production code paths.
**Consequences:** Suites can run in parallel files safely; CLI tests spawn the real CLI binary against the real server (no mocks).

## ADR-11: Device-flow CLI login (OAuth-style) as the default
**Context:** Typing a password into the CLI is the worst option (shoulder-surfing, shells logging, no revocation story); pasting a token is fine but requires finding the dashboard first.
**Decision:** `tmin login` defaults to a device flow: `POST /api/v1/auth/device/authorize` → short user code (dashless at rest, one-time binding) → the user approves at `/device` in a signed-in browser → the CLI polls `/api/v1/auth/device/token` every 5 s and stores a normal revocable API token (0600). `--token` and `--password` remain for scripted/offline cases.
**Consequences:** The CLI never handles the password; every device login ends in the same audited, revocable token object; codes are hashed, single-use, 600 s TTL (`db.deviceAuths`, sweeper-pruned). Trade-off: needs a browser on any device (not the same machine) plus outbound poll — acceptable and standard.

## ADR-12: Zero-dependency pure-JS QR SVG & shared pure modules for Workers parity
**Context:** Cloudflare Workers (`apps/worker/src/`) and `packages/protocol/src/` cannot import `node:*` modules or add external npm packages (`ws`-only budget).
**Decision:** Pure algorithms (TOTP Base32/HOTP, 24h time-series/latency analytics, tunnel browser-context resolution) live in `packages/shared/src/`, while dashboard QR code generation uses a self-contained pure-JS Reed-Solomon QR SVG encoder (`web/assets/qr.js`) with zero external dependencies.
**Consequences:** Identical validation, analytics, TOTP, and browser-routing semantics across Node and Cloudflare Workers without inflating the ~3 MB package footprint.
