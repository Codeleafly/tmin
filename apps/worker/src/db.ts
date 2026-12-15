/**
 * Durable Object SQLite-backed state store for Cloudflare Workers.
 * Persists a single serialized state snapshot inside SQLite kv table + transactional mutation,
 * keeping all invariants atomic inside the single-threaded Durable Object.
 */
import type { CfDurableObjectStorage, WorkerConfig } from "./cf-types";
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
  createdAt: number;
  policy?: RoutePolicy;
  customHeaders?: RouteCustomHeaders;
  inspectorEnabled?: boolean;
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
  webhooks: WebhookRow[];
  settings: { maintenanceMode: boolean; quotas?: PersistedQuotas };
}

function emptyWorkerDb(): WorkerDbShape {
  return {
    schemaVersion: 5,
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
    webhooks: [],
    settings: { maintenanceMode: false },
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
      if (!Array.isArray(this.db.webhooks)) this.db.webhooks = [];
      if (!this.db.settings) this.db.settings = { maintenanceMode: false };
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
}
