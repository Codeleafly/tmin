/** OpenAPI 3.0 spec generated from the implemented route table. Keep in sync (see test/openapi.test.ts). */

export interface RouteDoc {
  method: string;
  path: string;
  summary: string;
  auth: "none" | "session-or-token" | "admin";
  tags: string[];
}

export const ROUTE_TABLE: RouteDoc[] = [
  { method: "POST", path: "/api/v1/auth/register", summary: "Register a new account (reserves username)", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/login", summary: "Login (sets HttpOnly session cookie)", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/logout", summary: "Logout (revokes session)", auth: "session-or-token", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/forgot-password", summary: "Start password reset (generic response)", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/reset-password", summary: "Complete password reset", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/change-password", summary: "Change password (revokes other sessions)", auth: "session-or-token", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/totp/setup", summary: "Generate TOTP 2FA secret", auth: "session-or-token", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/totp/verify", summary: "Verify and enable TOTP 2FA", auth: "session-or-token", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/totp/disable", summary: "Disable TOTP 2FA", auth: "session-or-token", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/device/authorize", summary: "Start OAuth-style device login (CLI)", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/device/token", summary: "Poll device login; returns bearer token once approved", auth: "none", tags: ["auth"] },
  { method: "POST", path: "/api/v1/auth/device/verify", summary: "Check / approve / deny a device code (browser)", auth: "session-or-token", tags: ["auth"] },
  { method: "GET", path: "/api/v1/me", summary: "Current account", auth: "session-or-token", tags: ["me"] },
  { method: "PATCH", path: "/api/v1/me", summary: "Update account profile (email)", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/export", summary: "Export account data as JSON", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/logs", summary: "Recent request logs for my routes/tunnels", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/usage", summary: "Upload/download usage for current period", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/limits", summary: "Configured limits", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/tunnels", summary: "My tunnels (live + history)", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/routes", summary: "My route assignments + free slots", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/analytics", summary: "Time-series, status class & latency analytics", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/me/notifications", summary: "List account notifications", auth: "session-or-token", tags: ["me"] },
  { method: "POST", path: "/api/v1/me/notifications/read", summary: "Mark notifications as read", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/sessions", summary: "Active browser sessions", auth: "session-or-token", tags: ["me"] },
  { method: "DELETE", path: "/api/v1/sessions/{id}", summary: "Revoke a session", auth: "session-or-token", tags: ["me"] },
  { method: "GET", path: "/api/v1/tokens", summary: "List API tokens (never secrets)", auth: "session-or-token", tags: ["tokens"] },
  { method: "POST", path: "/api/v1/tokens", summary: "Create token (secret shown once)", auth: "session-or-token", tags: ["tokens"] },
  { method: "POST", path: "/api/v1/tokens/{id}/rotate", summary: "Rotate API token secret", auth: "session-or-token", tags: ["tokens"] },
  { method: "DELETE", path: "/api/v1/tokens/{id}", summary: "Revoke a token", auth: "session-or-token", tags: ["tokens"] },
  { method: "POST", path: "/api/v1/tunnels", summary: "Reserve a route slot for a tunnel", auth: "session-or-token", tags: ["tunnels"] },
  { method: "GET", path: "/api/v1/tunnels", summary: "List my tunnels", auth: "session-or-token", tags: ["tunnels"] },
  { method: "GET", path: "/api/v1/tunnels/{id}", summary: "Tunnel detail", auth: "session-or-token", tags: ["tunnels"] },
  { method: "DELETE", path: "/api/v1/tunnels/{id}", summary: "Terminate a tunnel", auth: "session-or-token", tags: ["tunnels"] },
  { method: "GET", path: "/api/v1/tunnels/{id}/metrics", summary: "Tunnel metrics + recent requests", auth: "session-or-token", tags: ["tunnels"] },
  { method: "GET", path: "/api/v1/routes", summary: "List my routes", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes", summary: "Allocate a route slot", auth: "session-or-token", tags: ["routes"] },
  { method: "GET", path: "/api/v1/routes/{id}", summary: "Route detail", auth: "session-or-token", tags: ["routes"] },
  { method: "PATCH", path: "/api/v1/routes/{id}/policy", summary: "Configure route access policy, headers, and inspector", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes/{id}/share-tokens", summary: "Create a route share token", auth: "session-or-token", tags: ["routes"] },
  { method: "DELETE", path: "/api/v1/routes/{id}/share-tokens/{tokenId}", summary: "Revoke a route share token", auth: "session-or-token", tags: ["routes"] },
  { method: "GET", path: "/api/v1/routes/{id}/collaborators", summary: "List route collaborators", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes/{id}/collaborators", summary: "Invite or update a route collaborator", auth: "session-or-token", tags: ["routes"] },
  { method: "DELETE", path: "/api/v1/routes/{id}/collaborators/{userId}", summary: "Remove a route collaborator", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes/{id}/circuit/reset", summary: "Reset route circuit breaker state", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes/{id}/cache/purge", summary: "Purge route micro-cache entries", auth: "session-or-token", tags: ["routes"] },
  { method: "POST", path: "/api/v1/routes/{id}/health-check", summary: "Run immediate upstream health check", auth: "session-or-token", tags: ["routes"] },
  { method: "DELETE", path: "/api/v1/routes/{id}", summary: "Release a route (refused while live)", auth: "session-or-token", tags: ["routes"] },
  { method: "GET", path: "/api/v1/inspector/requests", summary: "List captured requests (opt-in per route)", auth: "session-or-token", tags: ["inspector"] },
  { method: "GET", path: "/api/v1/inspector/bookmarks", summary: "List saved inspector bookmarks", auth: "session-or-token", tags: ["inspector"] },
  { method: "POST", path: "/api/v1/inspector/bookmarks", summary: "Save an inspector request bookmark", auth: "session-or-token", tags: ["inspector"] },
  { method: "DELETE", path: "/api/v1/inspector/bookmarks/{id}", summary: "Delete an inspector bookmark", auth: "session-or-token", tags: ["inspector"] },
  { method: "GET", path: "/api/v1/inspector/export", summary: "Export captured requests in HAR 1.2 format", auth: "session-or-token", tags: ["inspector"] },
  { method: "DELETE", path: "/api/v1/inspector/requests", summary: "Clear captured requests", auth: "session-or-token", tags: ["inspector"] },
  { method: "GET", path: "/api/v1/inspector/requests/{id}", summary: "Captured request detail", auth: "session-or-token", tags: ["inspector"] },
  { method: "POST", path: "/api/v1/inspector/requests/{id}/pin", summary: "Pin or unpin a captured request", auth: "session-or-token", tags: ["inspector"] },
  { method: "POST", path: "/api/v1/inspector/requests/{id}/replay", summary: "Replay a captured request through live tunnel", auth: "session-or-token", tags: ["inspector"] },
  { method: "GET", path: "/api/v1/webhooks", summary: "List configured webhooks", auth: "session-or-token", tags: ["webhooks"] },
  { method: "POST", path: "/api/v1/webhooks", summary: "Register a signed webhook", auth: "session-or-token", tags: ["webhooks"] },
  { method: "DELETE", path: "/api/v1/webhooks/{id}", summary: "Delete a webhook", auth: "session-or-token", tags: ["webhooks"] },
  { method: "POST", path: "/api/v1/webhooks/{id}/test", summary: "Send a signed test webhook event", auth: "session-or-token", tags: ["webhooks"] },
  { method: "GET", path: "/api/v1/webhooks/{id}/deliveries", summary: "List persisted webhook delivery logs", auth: "session-or-token", tags: ["webhooks"] },
  { method: "POST", path: "/api/v1/webhooks/{id}/deliveries/{deliveryId}/retry", summary: "Retry a failed webhook delivery", auth: "session-or-token", tags: ["webhooks"] },
  { method: "GET", path: "/api/v1/chat/messages", summary: "List chat messages in a room", auth: "session-or-token", tags: ["chat"] },
  { method: "POST", path: "/api/v1/chat/messages", summary: "Send a chat message to a room", auth: "session-or-token", tags: ["chat"] },
  { method: "DELETE", path: "/api/v1/chat/messages/{id}", summary: "Delete a chat message (author/admin)", auth: "session-or-token", tags: ["chat"] },
  { method: "GET", path: "/api/v1/events/stream", summary: "Server-Sent Events live stream", auth: "session-or-token", tags: ["events"] },
  { method: "GET", path: "/api/v1/announcement", summary: "Current global announcement banner", auth: "none", tags: ["events"] },
  { method: "GET", path: "/api/v1/admin/users", summary: "User directory (paginated, filterable)", auth: "admin", tags: ["admin"] },
  { method: "POST", path: "/api/v1/admin/users/approve-all", summary: "Bulk approve all pending users", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/users/{id}", summary: "User detail + usage", auth: "admin", tags: ["admin"] },
  { method: "PATCH", path: "/api/v1/admin/users/{id}/status", summary: "Suspend / reactivate", auth: "admin", tags: ["admin"] },
  { method: "PATCH", path: "/api/v1/admin/users/{id}/limits", summary: "Per-user quota overrides", auth: "admin", tags: ["admin"] },
  { method: "PATCH", path: "/api/v1/admin/users/{id}/role", summary: "Change role", auth: "admin", tags: ["admin"] },
  { method: "PATCH", path: "/api/v1/admin/users/{id}/username", summary: "Rename user (routes follow)", auth: "admin", tags: ["admin"] },
  { method: "POST", path: "/api/v1/admin/users/{id}/revoke-sessions", summary: "Revoke sessions + tokens", auth: "admin", tags: ["admin"] },
  { method: "POST", path: "/api/v1/admin/users/{id}/reset-password", summary: "Admin password reset", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/tunnels", summary: "All live tunnels", auth: "admin", tags: ["admin"] },
  { method: "DELETE", path: "/api/v1/admin/tunnels/{id}", summary: "Terminate any tunnel", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/anon", summary: "Anonymous sessions + expiry", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/metrics", summary: "Server metrics", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/analytics", summary: "Global time-series & latency analytics", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/audit-logs", summary: "Audit log search", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/audit-logs/export", summary: "Export audit logs as CSV or JSON", auth: "admin", tags: ["admin"] },
  { method: "POST", path: "/api/v1/admin/announcement", summary: "Set or clear global announcement banner", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/config/quotas", summary: "Global quota policy", auth: "admin", tags: ["admin"] },
  { method: "PATCH", path: "/api/v1/admin/config/quotas", summary: "Update global quota policy", auth: "admin", tags: ["admin"] },
  { method: "POST", path: "/api/v1/admin/maintenance", summary: "Toggle maintenance mode", auth: "admin", tags: ["admin"] },
  { method: "GET", path: "/api/v1/admin/health", summary: "Health + dependency status", auth: "admin", tags: ["admin"] },
];

export function buildOpenApi(baseUrl: string): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const r of ROUTE_TABLE) {
    const p = r.path.replace(/\{id\}/g, "{id}");
    paths[p] = paths[p] || {};
    paths[p][r.method.toLowerCase()] = {
      summary: r.summary,
      tags: r.tags,
      security: r.auth === "none" ? [] : [{ bearerAuth: [], cookieAuth: [] }],
      responses: {
        "200": { description: "OK" },
        "201": { description: "Created" },
        "400": { description: "Bad request (see error.code)" },
        "401": { description: "Not authenticated" },
        "403": { description: "Forbidden" },
        "404": { description: "Not found" },
        "429": { description: "Rate limited / quota exhausted" },
      },
    };
  }
  return {
    openapi: "3.0.3",
    info: {
      title: "tmin tunnel API",
      version: "v1",
      description:
        "Versioned REST API for the tmin self-hosted tunneling platform. Auth: HttpOnly session cookie (browser) or `Authorization: Bearer <token>` (CLI/API). Error bodies: `{ error: { code, message }, requestId }`.",
    },
    servers: [{ url: `${baseUrl}/api/v1` }],
    components: {
      securitySchemes: {
        bearerAuth: { type: "http", scheme: "bearer" },
        cookieAuth: { type: "apiKey", in: "cookie", name: "tmin_sid" },
      },
      schemas: {
        ApiError: {
          type: "object",
          properties: {
            error: {
              type: "object",
              properties: { code: { type: "string" }, message: { type: "string" } },
            },
            requestId: { type: "string" },
          },
        },
      },
    },
    paths,
  };
}
