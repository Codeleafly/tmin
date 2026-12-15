/** Validated application configuration (env-driven, fail-fast in production). */

export interface AppConfig {
  nodeEnv: string;
  port: number;
  host: string;
  logLevel: string;
  publicDomain: string;
  publicBaseUrl: string;
  trustProxy: boolean;
  sessionSecret: string;
  dataDir: string;
  dataFile: string;
  adminUsername: string;
  adminPassword: string;
  adminEmail: string;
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
  shutdownDrainMs: number;
  rateAuthPerMin: number;
  rateApiPerMin: number;
  ratePublicPerMin: number;
  requestLogRetentionDays: number;
  auditRetentionDays: number;
  anonCleanupIntervalMs: number;
  maintenanceMode: boolean;
  requireApproval: boolean;
  inspectorEnabled: boolean;
  inspectorMaxEntries: number;
  inspectorMaxBodyBytes: number;
  webhookAllowPrivate: boolean;
  tcpTunnelEnabled: boolean;
  tcpPortMin: number;
  tcpPortMax: number;
  tcpMaxConnections: number;
  http2Enabled: boolean;
  tlsCertFile: string;
  tlsKeyFile: string;
}

function env(name: string, fallback = ""): string {
  return process.env[name] ?? fallback;
}

function num(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  const v = Number(raw);
  if (!Number.isFinite(v)) throw new Error(`Invalid ${name}=${raw}: must be a number`);
  return v;
}

/**
 * Public domain injected by hosting platforms when none is configured.
 * Replit sets REPLIT_DOMAINS (comma-separated, dev + deployments);
 * REPLIT_DEV_DOMAIN exists only in the workspace.
 */
function platformPublicDomain(): string | null {
  const first = env("REPLIT_DOMAINS").split(",")[0]?.trim();
  if (first) return first;
  return env("REPLIT_DEV_DOMAIN").trim() || null;
}

export function loadConfig(): AppConfig {
  const nodeEnv = env("NODE_ENV", "development");
  const sessionSecret = env("SESSION_SECRET", "");
  if (nodeEnv === "production" && sessionSecret.length < 32) {
    throw new Error("SESSION_SECRET must be at least 32 chars in production.");
  }
  const port = num("PORT", 8080);
  const platformDomain = platformPublicDomain();
  const cfg: AppConfig = {
    nodeEnv,
    port,
    host: env("HOST").trim() || "0.0.0.0",
    logLevel: env("LOG_LEVEL", "info"),
    publicDomain: env("PUBLIC_DOMAIN") || platformDomain || `localhost:${port}`,
    publicBaseUrl: env("PUBLIC_BASE_URL") || (platformDomain ? `https://${platformDomain}` : `http://localhost:${port}`),
    trustProxy: env("TRUST_PROXY", "false") === "true",
    sessionSecret: sessionSecret || "dev-only-secret-not-for-production-0123456789",
    dataDir: env("DATA_DIR", "./data"),
    dataFile: env("DATA_FILE", "tmin.json"),
    adminUsername: env("ADMIN_USERNAME", "admin"),
    adminPassword: env("ADMIN_PASSWORD", ""),
    adminEmail: env("ADMIN_EMAIL", "admin@example.com"),
    anonymousTtlSeconds: num("ANONYMOUS_TUNNEL_TTL_SECONDS", 600),
    anonymousMaxPerIp: num("ANONYMOUS_MAX_PER_IP", 2),
    anonymousAbuseBlockSeconds: num("ANONYMOUS_ABUSE_BLOCK_SECONDS", 900),
    anonymousMaxBodyBytes: num("ANONYMOUS_MAX_BODY_BYTES", 524288),
    freeMaxConcurrentTunnels: num("FREE_MAX_CONCURRENT_TUNNELS", 3),
    freeUploadLimitBytes: num("FREE_UPLOAD_LIMIT_BYTES", 1073741824),
    freeDownloadLimitBytes: num("FREE_DOWNLOAD_LIMIT_BYTES", 1073741824),
    usageWarnPercent: num("USAGE_WARN_PERCENT", 80),
    requestTimeoutMs: num("REQUEST_TIMEOUT_MS", 30000),
    maxConcurrentPerTunnel: num("MAX_CONCURRENT_PER_TUNNEL", 50),
    maxBodyBytes: num("MAX_BODY_BYTES", 10485760),
    wsMaxFrameBytes: num("WS_MAX_FRAME_BYTES", 1048576),
    wsMaxLifetimeSeconds: num("WS_MAX_LIFETIME_SECONDS", 3600),
    heartbeatIntervalMs: num("HEARTBEAT_INTERVAL_MS", 25000),
    heartbeatTimeoutMs: num("HEARTBEAT_TIMEOUT_MS", 60000),
    shutdownDrainMs: num("SHUTDOWN_DRAIN_MS", 10000),
    rateAuthPerMin: num("RATE_AUTH_PER_MIN", 20),
    rateApiPerMin: num("RATE_API_PER_MIN", 300),
    ratePublicPerMin: num("RATE_PUBLIC_PER_MIN", 600),
    requestLogRetentionDays: num("REQUEST_LOG_RETENTION_DAYS", 7),
    auditRetentionDays: num("AUDIT_RETENTION_DAYS", 90),
    anonCleanupIntervalMs: num("ANON_CLEANUP_INTERVAL_MS", 60000),
    maintenanceMode: env("MAINTENANCE_MODE", "false") === "true",
    requireApproval: env("REQUIRE_APPROVAL", "true") !== "false",
    inspectorEnabled: env("INSPECTOR_ENABLED", "true") !== "false",
    inspectorMaxEntries: Math.max(50, Math.min(2000, num("INSPECTOR_MAX_ENTRIES", 500))),
    inspectorMaxBodyBytes: Math.max(256, Math.min(65536, num("INSPECTOR_MAX_BODY_BYTES", 4096))),
    webhookAllowPrivate: env("WEBHOOK_ALLOW_PRIVATE", nodeEnv === "production" ? "false" : "true") === "true",
    tcpTunnelEnabled: env("TCP_TUNNEL_ENABLED", "true") !== "false",
    tcpPortMin: num("TCP_PORT_MIN", 10000),
    tcpPortMax: num("TCP_PORT_MAX", 10999),
    tcpMaxConnections: Math.max(1, num("TCP_MAX_CONNECTIONS", 100)),
    http2Enabled: env("HTTP2_ENABLED", "false") === "true",
    tlsCertFile: env("TLS_CERT_FILE", "").trim(),
    tlsKeyFile: env("TLS_KEY_FILE", "").trim(),
  };
  if (cfg.anonymousTtlSeconds <= 0 || cfg.anonymousTtlSeconds > 7200) {
    throw new Error("ANONYMOUS_TUNNEL_TTL_SECONDS must be 1..7200");
  }
  if (cfg.freeMaxConcurrentTunnels < 1 || cfg.freeMaxConcurrentTunnels > 10) {
    throw new Error("FREE_MAX_CONCURRENT_TUNNELS must be 1..10");
  }
  if (cfg.tcpPortMin < 0 || cfg.tcpPortMax > 65535 || cfg.tcpPortMin > cfg.tcpPortMax) {
    throw new Error("TCP_PORT_MIN/TCP_PORT_MAX must be valid ports with min <= max");
  }
  if (cfg.http2Enabled && Boolean(cfg.tlsCertFile) !== Boolean(cfg.tlsKeyFile)) {
    throw new Error("TLS_CERT_FILE and TLS_KEY_FILE must both be set when using TLS for HTTP/2");
  }
  return cfg;
}
