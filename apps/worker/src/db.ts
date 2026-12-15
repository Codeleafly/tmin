/**
 * Durable Object SQLite-backed state store for Cloudflare Workers.
 * Persists a single serialized state snapshot inside SQLite kv table + transactional mutation,
 * keeping all invariants atomic inside the single-threaded Durable Object.
 */
import type { CfDurableObjectStorage, WorkerConfig } from "./cf-types";
import { pruneTransientRetention } from "../../../packages/shared/src/retention";
import { hashPassword, newId } from "./crypto";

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
  uploadLimit: number;
  downloadLimit: number;
  maxTunnels: number;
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
  resumeHash: string | null;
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

export interface WorkerDbShape {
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

function emptyWorkerDb(): WorkerDbShape {
  return {
    schemaVersion: 7,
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

export class WorkerStore {
  db: WorkerDbShape;
  private storage: CfDurableObjectStorage;

  constructor(storage: CfDurableObjectStorage) {
    this.storage = storage;
    storage.sql.exec("CREATE TABLE IF NOT EXISTS tmin_state (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
    const rows = storage.sql.exec<{ v: string }>("SELECT v FROM tmin_state WHERE k = 'db'").toArray();
    if (rows.length > 0) {
      this.db = JSON.parse(rows[0].v) as WorkerDbShape;
      if (!Array.isArray(this.db.inspector)) this.db.inspector = [];
      if (!Array.isArray(this.db.bookmarks)) this.db.bookmarks = [];
      if (!Array.isArray(this.db.webhooks)) this.db.webhooks = [];
      if (!Array.isArray(this.db.webhookDeliveries)) this.db.webhookDeliveries = [];
      if (!Array.isArray(this.db.notifications)) this.db.notifications = [];
      if (!Array.isArray(this.db.chatMessages)) this.db.chatMessages = [];
      if (!this.db.settings) this.db.settings = { maintenanceMode: false, announcement: null };
      if (this.db.settings.announcement === undefined) this.db.settings.announcement = null;
      this.db.schemaVersion = 7;
    } else {
      this.db = emptyWorkerDb();
      this.flush();
    }
  }

  flush(): void {
    const raw = JSON.stringify(this.db);
    this.storage.sql.exec("INSERT OR REPLACE INTO tmin_state (k, v) VALUES ('db', ?)", raw);
  }

  async bootstrapAdmin(cfg: WorkerConfig): Promise<void> {
    if (!cfg.adminPassword) return;
    const uname = cfg.adminUsername.toLowerCase();
    const existing = this.db.users.find((u) => u.usernameLower === uname && u.role === "admin");
    if (existing) return;
    const now = Date.now();
    this.db.users.push({
      id: newId("usr"),
      username: uname,
      usernameLower: uname,
      email: cfg.adminEmail.toLowerCase(),
      passwordHash: await hashPassword(cfg.adminPassword),
      role: "admin",
      status: "active",
      uploadLimit: -1,
      downloadLimit: -1,
      maxTunnels: -1,
      createdAt: now,
      updatedAt: now,
    });
    this.flush();
  }

  applyQuotas(cfg: WorkerConfig): void {
    const q = this.db.settings.quotas;
    if (!q) return;
    if (typeof q.freeMaxConcurrentTunnels === "number") cfg.freeMaxConcurrentTunnels = q.freeMaxConcurrentTunnels;
    if (typeof q.freeUploadLimitBytes === "number") cfg.freeUploadLimitBytes = q.freeUploadLimitBytes;
    if (typeof q.freeDownloadLimitBytes === "number") cfg.freeDownloadLimitBytes = q.freeDownloadLimitBytes;
    if (typeof q.anonymousTtlSeconds === "number") cfg.anonymousTtlSeconds = q.anonymousTtlSeconds;
    if (typeof q.usageWarnPercent === "number") cfg.usageWarnPercent = q.usageWarnPercent;
  }

  pruneRetention(now = Date.now(), liveTunnelIds?: Set<string>): boolean {
    return pruneTransientRetention(this.db, {
      now,
      retentionDays: 7,
      requestLogRetentionDays: 7,
      auditRetentionDays: 7,
      liveTunnelIds,
    });
  }
}
