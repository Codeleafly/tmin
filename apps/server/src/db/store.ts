/**
 * Durable JSON store with schema migrations and atomic writes.
 * Single-server mode: this file IS the database (documented in ARCHITECTURE.md).
 * Multi-instance mode: Postgres + pub/sub is planned (see PLAN.md Milestone H; not implemented).
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { randomUUID } from "node:crypto";

export const SCHEMA_VERSION = 7;

export interface RouteCollaborator {
  userId: string;
  username: string;
  role: "viewer" | "operator" | "admin";
  addedAt: number;
}

export interface RouteCircuitBreakerConfig {
  enabled: boolean;
  failureThreshold: number;
  cooldownSec: number;
}

export interface RouteHealthCheckConfig {
  enabled: boolean;
  path: string;
  expectedStatus: number;
  intervalSec: number;
}

export interface RouteHealthState {
  status: "up" | "down" | "unknown";
  lastStatus: number | null;
  latencyMs: number | null;
  checkedAt: number | null;
}

export interface InspectorBookmarkRow {
  id: string;
  userId: string;
  routeId: string;
  name: string;
  method: string;
  path: string;
  headers: Record<string, string>;
  body: string;
  createdAt: number;
  sourceInspectorId?: string;
}

export interface WebhookDeliveryRow {
  id: string;
  webhookId: string;
  userId: string;
  event: string;
  payload: Record<string, unknown>;
  status: number;
  latencyMs: number;
  error: string | null;
  at: number;
}

export interface NotificationRow {
  id: string;
  userId: string;
  type: string;
  title: string;
  message: string;
  read: boolean;
  createdAt: number;
  meta?: Record<string, unknown>;
}

export interface ShareTokenEntry {
  id: string;
  name: string;
  prefix: string;
  hash: string;
  createdAt: number;
  expiresAt: number | null;
}

export interface RoutePolicy {
  mode: "public" | "basic" | "bearer" | "ip_allowlist" | "share_token";
  basicUser?: string;
  secretHash?: string;
  allowlist?: string[];
  shareTokens?: ShareTokenEntry[];
  updatedAt: number;
}

export interface RouteCustomHeaders {
  request?: Record<string, string>;
  response?: Record<string, string>;
}

export interface RouteCorsConfig {
  enabled: boolean;
  origins: string[];
  methods: string[];
  credentials: boolean;
}

export interface RouteMockResponse {
  enabled: boolean;
  status: number;
  contentType: string;
  body: string;
}

export interface RouteStats {
  requestsCount: number;
  errorCount: number;
  upBytes: number;
  downBytes: number;
}

export interface UserTotpConfig {
  secret: string;
  enabled: boolean;
  createdAt: number;
}

export interface ChatMessageRow {
  id: string;
  room: string;
  userId: string;
  username: string;
  role: "admin" | "user";
  text: string;
  at: number;
}

export interface AnnouncementConfig {
  text: string;
  level: "info" | "warn" | "critical";
  updatedAt: number;
  updatedBy: string;
}

export interface UserRow {
  id: string;
  username: string;
  usernameLower: string;
  email: string;
  passwordHash: string;
  role: "admin" | "user";
  status: "pending" | "active" | "suspended";
  uploadLimit: number; // 0 = plan default; -1 = unlimited (admin)
  downloadLimit: number;
  maxTunnels: number; // 0 = plan default; -1 = unlimited (admin)
  createdAt: number;
  updatedAt: number;
  totp?: UserTotpConfig;
}

export interface SessionRow {
  id: string;
  userId: string;
  tokenHash: string;
  createdAt: number;
  expiresAt: number;
  ip: string;
  ua: string;
  revokedAt: number | null;
}

export interface TokenRow {
  id: string;
  userId: string;
  name: string;
  prefix: string;
  tokenHash: string;
  scopes: string[];
  createdAt: number;
  expiresAt: number | null;
  lastUsedAt: number | null;
  revokedAt: number | null;
}

export interface RouteRow {
  id: string;
  userId: string;
  usernameLower: string;
  slot: number;
  slug?: string | null;
  createdAt: number;
  policy?: RoutePolicy;
  customHeaders?: RouteCustomHeaders;
  inspectorEnabled?: boolean;
  paused?: boolean;
  offlineMessage?: string;
  rateLimitPerMin?: number;
  denylist?: string[];
  cors?: RouteCorsConfig;
  mockResponse?: RouteMockResponse;
  rewritePrefix?: string;
  removeHeaders?: string[];
  stats?: RouteStats;
  collaborators?: RouteCollaborator[];
  maxBodyBytes?: number;
  timeoutMs?: number;
  allowedMethods?: string[];
  blockedUserAgents?: string[];
  allowedCountries?: string[];
  addQuery?: Record<string, string>;
  stripQuery?: string[];
  redactHeaders?: string[];
  offlineTitle?: string;
  circuitBreaker?: RouteCircuitBreakerConfig;
  cacheTtlSeconds?: number;
  healthCheck?: RouteHealthCheckConfig;
  healthState?: RouteHealthState;
}

export interface AnonSessionRow {
  id: string;
  pathToken: string;
  tunnelId: string | null;
  ipHash: string;
  createdAt: number;
  expiresAt: number;
  status: "active" | "expired" | "closed";
}

export interface UsageRow {
  userId: string;
  day: string;
  up: number;
  down: number;
  updatedAt: number;
}

export interface ResetRow {
  id: string;
  userId: string;
  tokenHash: string;
  createdAt: number;
  expiresAt: number;
  usedAt: number | null;
}

/**
 * OAuth-style device authorization request (CLI login).
 * Only the hash of the device code is stored; user codes are one-time and short-lived.
 */
export interface DeviceAuthRow {
  id: string;
  deviceCodeHash: string;
  userCode: string;
  clientName: string;
  createdAt: number;
  expiresAt: number;
  intervalSeconds: number;
  lastPollAt: number | null;
  status: "pending" | "approved" | "denied" | "consumed";
  userId: string | null;
  approvedAt: number | null;
}

export interface AuditRow {
  id: string;
  at: number;
  actorId: string | null;
  actor: string;
  action: string;
  target: string;
  result: string;
  ip: string;
}

export interface RequestLogRow {
  id: string;
  at: number;
  requestId: string;
  method: string;
  path: string;
  status: number;
  ms: number;
  upBytes: number;
  downBytes: number;
  tunnelId: string;
  routeId: string;
}

export interface InspectorEntryRow {
  id: string;
  at: number;
  requestId: string;
  tunnelId: string;
  routeId: string;
  userId: string;
  method: string;
  path: string;
  status: number;
  ms: number;
  clientIp: string;
  reqHeaders: Record<string, string>;
  resHeaders: Record<string, string>;
  reqPreview: string;
  resPreview: string;
  upBytes: number;
  downBytes: number;
  replayable: boolean;
  pinned?: boolean;
}

export interface WebhookRow {
  id: string;
  userId: string;
  url: string;
  events: string[];
  secret: string;
  enabled: boolean;
  createdAt: number;
  lastDeliveryAt: number | null;
  lastStatus: number | null;
}

export interface TunnelMetaRow {
  id: string;
  userId: string | null;
  routeId: string | null;
  routePath: string;
  slot: number;
  label: string;
  status: "connected" | "closed";
  anon: boolean;
  anonSessionId: string | null;
  connectedAt: number;
  lastSeenAt: number;
  closedAt: number | null;
  upBytes: number;
  downBytes: number;
}

export interface PersistedQuotas {
  freeMaxConcurrentTunnels?: number;
  freeUploadLimitBytes?: number;
  freeDownloadLimitBytes?: number;
  anonymousTtlSeconds?: number;
  usageWarnPercent?: number;
}

export interface DbShape {
  schemaVersion: number;
  users: UserRow[];
  sessions: SessionRow[];
  tokens: TokenRow[];
  routes: RouteRow[];
  anonSessions: AnonSessionRow[];
  usage: UsageRow[];
  resets: ResetRow[];
  audit: AuditRow[];
  requestLogs: RequestLogRow[];
  tunnels: TunnelMetaRow[];
  deviceAuths: DeviceAuthRow[];
  inspector: InspectorEntryRow[];
  bookmarks: InspectorBookmarkRow[];
  webhooks: WebhookRow[];
  webhookDeliveries: WebhookDeliveryRow[];
  notifications: NotificationRow[];
  chatMessages: ChatMessageRow[];
  settings: { maintenanceMode: boolean; quotas?: PersistedQuotas; announcement?: AnnouncementConfig | null };
}

export function emptyDb(): DbShape {
  return {
    schemaVersion: SCHEMA_VERSION,
    users: [],
    sessions: [],
    tokens: [],
    routes: [],
    anonSessions: [],
    usage: [],
    resets: [],
    audit: [],
    requestLogs: [],
    tunnels: [],
    deviceAuths: [],
    inspector: [],
    bookmarks: [],
    webhooks: [],
    webhookDeliveries: [],
    notifications: [],
    chatMessages: [],
    settings: { maintenanceMode: false, announcement: null },
  };
}

/** Sequential migrations: v1 -> v2 -> v3 -> v4 -> v5 -> v6 -> v7. */
export function migrate(db: Record<string, unknown>): DbShape {
  const d = db as Partial<DbShape> & { version?: number };
  let v: number = typeof d.schemaVersion === "number" ? d.schemaVersion : (d.version ?? 0);
  const base: DbShape = {
    schemaVersion: 0,
    users: (d.users as DbShape["users"]) ?? [],
    sessions: (d.sessions as DbShape["sessions"]) ?? [],
    tokens: (d.tokens as DbShape["tokens"]) ?? [],
    routes: (d.routes as DbShape["routes"]) ?? [],
    anonSessions: (d.anonSessions as DbShape["anonSessions"]) ?? [],
    usage: (d.usage as DbShape["usage"]) ?? [],
    resets: (d.resets as DbShape["resets"]) ?? [],
    audit: (d.audit as DbShape["audit"]) ?? [],
    requestLogs: (d.requestLogs as DbShape["requestLogs"]) ?? [],
    tunnels: (d.tunnels as DbShape["tunnels"]) ?? [],
    deviceAuths: (d.deviceAuths as DbShape["deviceAuths"]) ?? [],
    inspector: (d.inspector as DbShape["inspector"]) ?? [],
    bookmarks: (d.bookmarks as DbShape["bookmarks"]) ?? [],
    webhooks: (d.webhooks as DbShape["webhooks"]) ?? [],
    webhookDeliveries: (d.webhookDeliveries as DbShape["webhookDeliveries"]) ?? [],
    notifications: (d.notifications as DbShape["notifications"]) ?? [],
    chatMessages: (d.chatMessages as DbShape["chatMessages"]) ?? [],
    settings: (d.settings as DbShape["settings"]) ?? { maintenanceMode: false },
  };
  if (v < 1) {
    for (const u of base.users) {
      u.usernameLower = (u.usernameLower || u.username || "").toLowerCase();
      if (u.role !== "admin") u.role = "user";
      if (u.status !== "suspended" && u.status !== "pending") u.status = "active";
    }
    v = 1;
  }
  if (v < 2) {
    for (const u of base.users) {
      if (typeof u.uploadLimit !== "number") u.uploadLimit = 0;
      if (typeof u.downloadLimit !== "number") u.downloadLimit = 0;
      if (typeof u.maxTunnels !== "number") u.maxTunnels = 0;
    }
    for (const t of base.tokens) {
      if (!t.prefix) t.prefix = `tm_${randomUUID().slice(0, 8)}`;
      if (!Array.isArray(t.scopes)) t.scopes = ["tunnel", "api"];
    }
    v = 2;
  }
  if (v < 3) {
    if (!Array.isArray(base.anonSessions)) base.anonSessions = [];
    if (!Array.isArray(base.tunnels)) base.tunnels = [];
    v = 3;
  }
  if (v < 4) {
    if (!Array.isArray(base.deviceAuths)) base.deviceAuths = [];
    v = 4;
  }
  if (v < 5) {
    // v5: request inspector entries, webhooks, persisted quota settings, route policy defaults
    if (!Array.isArray(base.inspector)) base.inspector = [];
    if (!Array.isArray(base.webhooks)) base.webhooks = [];
    if (!base.settings || typeof base.settings !== "object") base.settings = { maintenanceMode: false };
    v = 5;
  }
  if (v < 6) {
    // v6: real-time chat messages, announcement banner, TOTP 2FA, advanced route controls
    if (!Array.isArray(base.chatMessages)) base.chatMessages = [];
    if (base.settings.announcement === undefined) base.settings.announcement = null;
    v = 6;
  }
  if (v < 7) {
    // v7: inspector bookmarks, webhook delivery logs, notifications, route collaborators & resilience
    if (!Array.isArray(base.bookmarks)) base.bookmarks = [];
    if (!Array.isArray(base.webhookDeliveries)) base.webhookDeliveries = [];
    if (!Array.isArray(base.notifications)) base.notifications = [];
    v = 7;
  }
  base.schemaVersion = SCHEMA_VERSION;
  return base;
}

export class Store {
  db: DbShape;
  private file: string;
  private dirty = false;
  private timer: NodeJS.Timeout | null = null;
  private saving = false;
  /** In-process mutex chain for transactional sections. */
  private chain: Promise<void> = Promise.resolve();

  constructor(db: DbShape, file: string) {
    this.db = db;
    this.file = file;
  }

  static async open(dir: string, file: string): Promise<Store> {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const full = path.join(dir, file);
    let db: DbShape;
    try {
      const raw = await fs.readFile(full, "utf8");
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      db = migrate(parsed);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        db = emptyDb();
        await fs.writeFile(full + ".tmp", JSON.stringify(db, null, 2), { mode: 0o600 });
        await fs.rename(full + ".tmp", full);
      } else {
        throw err;
      }
    }
    const store = new Store(db, full);
    store.timer = setInterval(() => {
      void store.flush().catch(() => undefined);
    }, 2000);
    store.timer.unref?.();
    return store;
  }

  markDirty(): void {
    this.dirty = true;
  }

  async flush(): Promise<void> {
    if (!this.dirty || this.saving) return;
    this.saving = true;
    try {
      const tmp = this.file + ".tmp";
      await fs.writeFile(tmp, JSON.stringify(this.db), { mode: 0o600 });
      await fs.rename(tmp, this.file);
      this.dirty = false;
    } finally {
      this.saving = false;
    }
  }

  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    await this.flush();
  }

  /** Run fn exclusively (serializes concurrent allocations). */
  async tx<T>(fn: () => T | Promise<T>): Promise<T> {
    let release!: () => void;
    const prev = this.chain;
    this.chain = new Promise<void>((res) => {
      release = res;
    });
    await prev;
    try {
      const out = await fn();
      this.markDirty();
      return out;
    } finally {
      release();
    }
  }
}
