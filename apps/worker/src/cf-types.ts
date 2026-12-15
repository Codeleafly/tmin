/** Minimal ambient Cloudflare Workers + Durable Objects types (zero external npm deps). */

export interface CfSqlCursor<T = Record<string, unknown>> {
  toArray(): T[];
  one(): T;
  readonly rowsRead: number;
  readonly rowsWritten: number;
}

export interface CfSqlStorage {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): CfSqlCursor<T>;
}

export interface CfDurableObjectStorage {
  sql: CfSqlStorage;
  transactionSync<T>(fn: () => T): T;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  getAlarm(): Promise<number | null>;
}

export interface CfDurableObjectState {
  storage: CfDurableObjectStorage;
  blockConcurrencyWhile<T>(fn: () => Promise<T>): Promise<T>;
  waitUntil(promise: Promise<unknown>): void;
}

export interface CfDurableObjectStub {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface CfDurableObjectNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): CfDurableObjectStub;
}

export interface CfFetcher {
  fetch(input: Request | string, init?: RequestInit): Promise<Response>;
}

export interface CfWebSocket {
  accept(): void;
  send(data: string | ArrayBuffer | ArrayBufferView): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "message" | "close" | "error", listener: (ev: { data?: unknown; code?: number; reason?: string }) => void): void;
  readonly readyState: number;
}

export interface CfWebSocketPair {
  0: CfWebSocket;
  1: CfWebSocket;
}

export interface WorkerEnv {
  TMIN_HUB: CfDurableObjectNamespace;
  ASSETS: CfFetcher;
  NODE_ENV?: string;
  PUBLIC_DOMAIN?: string;
  PUBLIC_BASE_URL?: string;
  SESSION_SECRET?: string;
  ADMIN_USERNAME?: string;
  ADMIN_PASSWORD?: string;
  ADMIN_EMAIL?: string;
  REQUIRE_APPROVAL?: string;
  ANONYMOUS_TUNNEL_TTL_SECONDS?: string;
  ANONYMOUS_MAX_PER_IP?: string;
  ANONYMOUS_ABUSE_BLOCK_SECONDS?: string;
  ANONYMOUS_MAX_BODY_BYTES?: string;
  FREE_MAX_CONCURRENT_TUNNELS?: string;
  FREE_UPLOAD_LIMIT_BYTES?: string;
  FREE_DOWNLOAD_LIMIT_BYTES?: string;
  USAGE_WARN_PERCENT?: string;
  REQUEST_TIMEOUT_MS?: string;
  MAX_CONCURRENT_PER_TUNNEL?: string;
  MAX_BODY_BYTES?: string;
  WS_MAX_FRAME_BYTES?: string;
  WS_MAX_LIFETIME_SECONDS?: string;
  HEARTBEAT_INTERVAL_MS?: string;
  HEARTBEAT_TIMEOUT_MS?: string;
  RATE_AUTH_PER_MIN?: string;
  RATE_API_PER_MIN?: string;
  RATE_PUBLIC_PER_MIN?: string;
  INSPECTOR_ENABLED?: string;
  INSPECTOR_MAX_ENTRIES?: string;
  INSPECTOR_MAX_BODY_BYTES?: string;
  WEBHOOK_ALLOW_PRIVATE?: string;
  MAINTENANCE_MODE?: string;
}

export interface WorkerConfig {
  nodeEnv: string;
  publicBaseUrl: string;
  publicDomain: string;
  sessionSecret: string;
  adminUsername: string;
  adminPassword: string;
  adminEmail: string;
  requireApproval: boolean;
  anonymousTtlSeconds: number;
  anonymousMaxPerIp: number;
  anonymousAbuseBlockSeconds: number;
  anonymousMaxBodyBytes: number;
  freeMaxConcurrentTunnels: number;
  freeUploadLimitBytes: number;
  freeDownloadLimitBytes: number;
  usageWarnPercent: number;
  requestTimeoutMs: number;
  maxConcurrentPerTunnel: number;
  maxBodyBytes: number;
  wsMaxFrameBytes: number;
  wsMaxLifetimeSeconds: number;
  heartbeatIntervalMs: number;
  heartbeatTimeoutMs: number;
  rateAuthPerMin: number;
  rateApiPerMin: number;
  ratePublicPerMin: number;
  inspectorEnabled: boolean;
  inspectorMaxEntries: number;
  inspectorMaxBodyBytes: number;
  webhookAllowPrivate: boolean;
  maintenanceMode: boolean;
}
