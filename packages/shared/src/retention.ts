/**
 * Shared 7-day automatic retention pruning for transient, expired, and log records.
 * Zero node:* imports (used by both Node server sweeper and Cloudflare Worker DO alarm).
 */

export const DEFAULT_RETENTION_DAYS = 7;

export interface RetentionDbLike {
  anonSessions: Array<{ expiresAt: number; status: string }>;
  tunnels: Array<{ id: string; status: string; connectedAt: number; lastSeenAt: number; closedAt: number | null }>;
  sessions: Array<{ expiresAt: number; revokedAt: number | null }>;
  resets: Array<{ expiresAt: number; usedAt: number | null }>;
  deviceAuths: Array<{ expiresAt: number; status: string; createdAt: number; approvedAt: number | null }>;
  tokens: Array<{ expiresAt: number | null; revokedAt: number | null }>;
  requestLogs: Array<{ at: number }>;
  inspector: Array<{ at: number; pinned?: boolean }>;
  webhookDeliveries: Array<{ at: number }>;
  notifications: Array<{ createdAt: number }>;
  chatMessages: Array<{ at: number }>;
  usage: Array<{ day: string; updatedAt: number }>;
  audit: Array<{ at: number }>;
}

export interface PruneRetentionOpts {
  now?: number;
  retentionDays?: number;
  requestLogRetentionDays?: number;
  auditRetentionDays?: number;
  liveTunnelIds?: Set<string>;
}

function filterInPlace<T>(arr: T[], pred: (item: T) => boolean): boolean {
  const next = arr.filter(pred);
  if (next.length === arr.length) return false;
  arr.length = 0;
  arr.push(...next);
  return true;
}

/**
 * Deletes expired/stale transient records older than retentionDays (default 7 days)
 * while preserving active accounts, routes, active tokens, bookmarks, and pinned inspector entries.
 * Returns true if any record was removed.
 */
export function pruneTransientRetention(db: RetentionDbLike, opts: PruneRetentionOpts = {}): boolean {
  const now = opts.now ?? Date.now();
  const days = opts.retentionDays ?? DEFAULT_RETENTION_DAYS;
  const cut = now - days * 86400_000;
  const reqCut = now - (opts.requestLogRetentionDays ?? days) * 86400_000;
  const audCut = now - (opts.auditRetentionDays ?? days) * 86400_000;
  const authCut = Math.max(cut, now - 86400_000);
  const devCut = Math.max(cut, now - 3600_000);
  const cutDay = new Date(cut).toISOString().slice(0, 10);
  const live = opts.liveTunnelIds;

  let dirty = false;

  if (filterInPlace(db.anonSessions, (s) => (s.status === "active" && s.expiresAt > now) || s.expiresAt >= cut)) {
    dirty = true;
  }

  if (filterInPlace(db.tunnels, (t) => {
    if (live && live.has(t.id)) return true;
    if (t.status !== "closed" && !live) return true;
    const refAt = t.closedAt ?? t.lastSeenAt ?? t.connectedAt;
    return refAt >= cut;
  })) {
    dirty = true;
  }

  if (filterInPlace(db.sessions, (s) => s.expiresAt > authCut && (s.revokedAt === null || s.revokedAt > authCut))) {
    dirty = true;
  }

  if (filterInPlace(db.resets, (r) => r.expiresAt > authCut && (r.usedAt === null || r.usedAt > authCut))) {
    dirty = true;
  }

  if (filterInPlace(db.deviceAuths, (d) => d.expiresAt > devCut && (d.status === "pending" || (d.approvedAt ?? d.createdAt) >= cut))) {
    dirty = true;
  }

  if (filterInPlace(db.tokens, (t) => {
    if (t.revokedAt !== null) return t.revokedAt >= cut;
    if (t.expiresAt !== null && t.expiresAt <= now) return t.expiresAt >= cut;
    return true;
  })) {
    dirty = true;
  }

  const nextLogs = db.requestLogs.filter((r) => r.at >= reqCut).slice(-2000);
  if (nextLogs.length !== db.requestLogs.length) {
    db.requestLogs.length = 0;
    db.requestLogs.push(...nextLogs);
    dirty = true;
  }

  if (filterInPlace(db.inspector, (x) => !!x.pinned || x.at >= cut)) {
    dirty = true;
  }

  if (filterInPlace(db.webhookDeliveries, (d) => d.at >= cut)) {
    dirty = true;
  }

  if (filterInPlace(db.notifications, (n) => n.createdAt >= cut)) {
    dirty = true;
  }

  if (filterInPlace(db.chatMessages, (m) => m.at >= cut)) {
    dirty = true;
  }

  if (filterInPlace(db.usage, (u) => u.day >= cutDay)) {
    dirty = true;
  }

  const nextAudit = db.audit.filter((a) => a.at >= audCut).slice(-5000);
  if (nextAudit.length !== db.audit.length) {
    db.audit.length = 0;
    db.audit.push(...nextAudit);
    dirty = true;
  }

  return dirty;
}
