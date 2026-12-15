/** Worker auth & OAuth-style device authorization flow handlers. */
import { validateUsername } from "../../../packages/shared/src/usernames";
import { str } from "../../../packages/shared/src/validate";
import type { ErrorCode } from "../../../packages/shared/src/errors";
import type { WorkerConfig } from "./cf-types";
import type { WorkerStore } from "./db";
import { hashPassword, verifyPassword, newBearerToken, newSessionToken, sha256Hex, newId, randomBytes } from "./crypto";
import {
  jsonRes, errRes, readJsonBody, clientIp, resolveAuth, requireActiveUser, requireScope, publicUser, audit,
  buildSessionCookie, clearSessionCookie, parseCookie, SESSION_COOKIE, SESSION_TTL_MS,
} from "./helpers";
import { generateTotpSecret, verifyTotpCode, buildOtpAuthUri } from "./totp";
import { pushWorkerNotification } from "./resilience";

const USER_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ23456789";

function generateUserCode(): string {
  const bytes = randomBytes(8);
  let out = "";
  for (let i = 0; i < 8; i++) out += USER_CODE_ALPHABET[bytes[i] % USER_CODE_ALPHABET.length];
  return out;
}

function formatUserCode(code: string): string {
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

function normalizeUserCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function handleWorkerAuth(
  req: Request,
  store: WorkerStore,
  cfg: WorkerConfig,
  pathname: string,
  requestId: string,
): Promise<Response | null> {
  const method = req.method.toUpperCase();
  const ip = clientIp(req);
  const secure = cfg.publicBaseUrl.startsWith("https://");

  if (method === "POST" && pathname === "/api/v1/auth/register") {
    const body = await readJsonBody(req, 8192);
    if (!str(body.username, 64) || !str(body.email, 254) || !str(body.password, 256)) {
      return errRes("BAD_REQUEST", "username, email and password are required.", requestId);
    }
    const v = validateUsername(body.username as string);
    if (!v.ok) return errRes(v.code, v.message, requestId);
    const email = (body.email as string).trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return errRes("BAD_REQUEST", "Invalid email address.", requestId);
    }
    if (store.db.users.some((u) => u.usernameLower === v.value)) {
      return errRes("USERNAME_TAKEN", `Username "${v.value}" is already taken.`, requestId);
    }
    if (store.db.users.some((u) => u.email === email)) {
      return errRes("CONFLICT", "An account with this email already exists.", requestId);
    }
    let pwHash: string;
    try {
      pwHash = await hashPassword(body.password as string);
    } catch (e) {
      return errRes("BAD_REQUEST", (e as Error).message, requestId);
    }
    const now = Date.now();
    const user = {
      id: newId("usr"),
      username: v.value,
      usernameLower: v.value,
      email,
      passwordHash: pwHash,
      role: "user" as const,
      status: (cfg.requireApproval ? "pending" : "active") as "pending" | "active",
      uploadLimit: 0,
      downloadLimit: 0,
      maxTunnels: 0,
      createdAt: now,
      updatedAt: now,
    };
    store.db.users.push(user);
    const { secret, hash } = await newSessionToken();
    store.db.sessions.push({
      id: newId("ses"),
      userId: user.id,
      tokenHash: hash,
      createdAt: now,
      expiresAt: now + SESSION_TTL_MS,
      ip,
      ua: (req.headers.get("user-agent") || "").slice(0, 256),
      revokedAt: null,
    });
    audit(store, { actor: user.usernameLower, action: "auth.register", target: `${user.id}:${user.status}`, result: "ok", ip });
    store.flush();
    return jsonRes(201, { user: publicUser(user, cfg) }, requestId, { "set-cookie": buildSessionCookie(secret, secure) });
  }

  if (method === "POST" && pathname === "/api/v1/auth/login") {
    const body = await readJsonBody(req, 8192);
    if (!str(body.login, 254) || !str(body.password, 256)) {
      return errRes("BAD_REQUEST", "login and password are required.", requestId);
    }
    const l = (body.login as string).trim().toLowerCase();
    const user = store.db.users.find((u) => u.usernameLower === l || u.email === l);
    const ok = user && user.status !== "suspended" && (await verifyPassword(body.password as string, user.passwordHash));
    if (!ok) {
      audit(store, { actor: l.slice(0, 64), action: "auth.login", target: "-", result: "denied", ip });
      store.flush();
      return errRes("INVALID_CREDENTIALS", "Invalid credentials.", requestId);
    }
    if (user.totp?.enabled) {
      const totpCode = typeof body.totpCode === "string" ? body.totpCode : "";
      if (!totpCode.trim()) {
        return errRes("TOTP_REQUIRED", "Two-factor authentication code required.", requestId);
      }
      if (!(await verifyTotpCode(user.totp.secret, totpCode))) {
        audit(store, { actorId: user.id, actor: user.usernameLower, action: "auth.login", target: user.id, result: "denied:totp", ip });
        store.flush();
        return errRes("INVALID_CREDENTIALS", "Invalid two-factor authentication code.", requestId);
      }
    }
    const { secret, hash } = await newSessionToken();
    const now = Date.now();
    store.db.sessions.push({
      id: newId("ses"),
      userId: user.id,
      tokenHash: hash,
      createdAt: now,
      expiresAt: now + SESSION_TTL_MS,
      ip,
      ua: (req.headers.get("user-agent") || "").slice(0, 256),
      revokedAt: null,
    });
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "auth.login", target: user.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, { user: publicUser(user, cfg) }, requestId, { "set-cookie": buildSessionCookie(secret, secure) });
  }

  if (method === "POST" && pathname === "/api/v1/auth/logout") {
    const ctx = await resolveAuth(store, req);
    const sid = parseCookie(req, SESSION_COOKIE);
    if (sid) {
      const h = await sha256Hex(sid);
      const s = store.db.sessions.find((x) => x.tokenHash === h);
      if (s) s.revokedAt = Date.now();
    }
    if (ctx.user) audit(store, { actorId: ctx.user.id, actor: ctx.user.usernameLower, action: "auth.logout", target: ctx.user.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, { ok: true }, requestId, { "set-cookie": clearSessionCookie(secure) });
  }

  if (method === "POST" && pathname === "/api/v1/auth/forgot-password") {
    const body = await readJsonBody(req, 8192);
    const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const user = store.db.users.find((u) => u.email === email);
    let debugToken: string | undefined;
    if (user) {
      const { secret, hash } = await newBearerToken();
      const now = Date.now();
      store.db.resets.push({ id: newId("rst"), userId: user.id, tokenHash: hash, createdAt: now, expiresAt: now + 3600_000, usedAt: null });
      audit(store, { actor: user.usernameLower, action: "auth.forgot", target: user.id, result: "ok", ip });
      if (cfg.nodeEnv !== "production") debugToken = secret;
      store.flush();
    }
    return jsonRes(200, { ok: true, ...(debugToken ? { resetToken: debugToken } : {}) }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/reset-password") {
    const body = await readJsonBody(req, 8192);
    if (!str(body.token, 512) || !str(body.newPassword, 256)) {
      return errRes("BAD_REQUEST", "token and newPassword are required.", requestId);
    }
    const hash = await sha256Hex(body.token as string);
    const row = store.db.resets.find((r) => r.tokenHash === hash);
    if (!row || row.usedAt !== null || row.expiresAt <= Date.now()) {
      return errRes("BAD_REQUEST", "Reset token is invalid or expired.", requestId);
    }
    let pwHash: string;
    try {
      pwHash = await hashPassword(body.newPassword as string);
    } catch (e) {
      return errRes("BAD_REQUEST", (e as Error).message, requestId);
    }
    const now = Date.now();
    const u = store.db.users.find((x) => x.id === row.userId);
    if (u) {
      u.passwordHash = pwHash;
      u.updatedAt = now;
    }
    row.usedAt = now;
    for (const s of store.db.sessions) if (s.userId === row.userId && s.revokedAt === null) s.revokedAt = now;
    for (const t of store.db.tokens) if (t.userId === row.userId && t.revokedAt === null) t.revokedAt = now;
    audit(store, { actor: row.userId, action: "auth.reset", target: row.userId, result: "ok", ip });
    store.flush();
    return jsonRes(200, { ok: true }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/change-password") {
    const ctx = await resolveAuth(store, req);
    if (!ctx.user) return errRes("NOT_AUTHENTICATED", "Authentication required.", requestId);
    const body = await readJsonBody(req, 8192);
    if (!str(body.currentPassword, 256) || !str(body.newPassword, 256)) {
      return errRes("BAD_REQUEST", "currentPassword and newPassword are required.", requestId);
    }
    if (!(await verifyPassword(body.currentPassword as string, ctx.user.passwordHash))) {
      return errRes("INVALID_CREDENTIALS", "Current password is incorrect.", requestId);
    }
    let pwHash: string;
    try {
      pwHash = await hashPassword(body.newPassword as string);
    } catch (e) {
      return errRes("BAD_REQUEST", (e as Error).message, requestId);
    }
    const now = Date.now();
    ctx.user.passwordHash = pwHash;
    ctx.user.updatedAt = now;
    const curSid = parseCookie(req, SESSION_COOKIE);
    const curHash = curSid ? await sha256Hex(curSid) : null;
    for (const s of store.db.sessions) {
      if (s.userId === ctx.user.id && s.revokedAt === null && (!curHash || s.tokenHash !== curHash)) s.revokedAt = now;
    }
    if (body.revokeTokens === true) {
      for (const t of store.db.tokens) if (t.userId === ctx.user.id && t.revokedAt === null) t.revokedAt = now;
    }
    audit(store, { actorId: ctx.user.id, actor: ctx.user.usernameLower, action: "auth.change-password", target: ctx.user.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, { ok: true }, requestId);
  }

  // ---- device flow ----
  if (method === "POST" && pathname === "/api/v1/auth/device/authorize") {
    const body = await readJsonBody(req, 4096);
    const clientName = typeof body.clientName === "string" && body.clientName.trim() ? body.clientName.trim().slice(0, 64) : "tmin CLI";
    const deviceCode = toBase64Url(randomBytes(32));
    const now = Date.now();
    let userCode = generateUserCode();
    for (let i = 0; i < 5; i++) {
      if (!store.db.deviceAuths.some((d) => d.userCode === userCode && d.status === "pending" && d.expiresAt > now)) break;
      userCode = generateUserCode();
    }
    store.db.deviceAuths.push({
      id: newId("dev"),
      deviceCodeHash: await sha256Hex(deviceCode),
      userCode,
      clientName,
      createdAt: now,
      expiresAt: now + 600_000,
      intervalSeconds: 5,
      lastPollAt: null,
      status: "pending",
      userId: null,
      approvedAt: null,
    });
    audit(store, { actor: "anonymous", action: "device.authorize", target: clientName, result: "ok", ip });
    store.flush();
    return jsonRes(201, {
      device_code: deviceCode,
      user_code: formatUserCode(userCode),
      verification_uri: `${cfg.publicBaseUrl}/device`,
      verification_uri_complete: `${cfg.publicBaseUrl}/device?code=${encodeURIComponent(formatUserCode(userCode))}`,
      expires_in: 600,
      interval: 5,
    }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/device/token") {
    const body = await readJsonBody(req, 4096);
    const deviceCode = typeof body.device_code === "string" ? body.device_code : "";
    if (!deviceCode) return errRes("BAD_REQUEST", "device_code is required.", requestId);
    const dHash = await sha256Hex(deviceCode);
    const row = store.db.deviceAuths.find((d) => d.deviceCodeHash === dHash);
    if (!row || row.status === "consumed") return errRes("INVALID_DEVICE_CODE", "Unknown device code.", requestId);
    const now = Date.now();
    if (row.expiresAt <= now && row.status !== "approved") return errRes("DEVICE_CODE_EXPIRED", "This device code has expired. Run `tmin login` again.", requestId);
    if (row.status === "denied") return errRes("ACCESS_DENIED", "The request was denied in the browser.", requestId);
    if (row.status === "pending") {
      if (row.lastPollAt !== null && now - row.lastPollAt < row.intervalSeconds * 1000) {
        return errRes("SLOW_DOWN", "Polling too fast; wait for the interval.", requestId);
      }
      row.lastPollAt = now;
      store.flush();
      return errRes("AUTHORIZATION_PENDING", "The user has not approved this request yet.", requestId);
    }
    if (row.expiresAt <= now) return errRes("DEVICE_CODE_EXPIRED", "This device code has expired. Run `tmin login` again.", requestId);
    const user = store.db.users.find((u) => u.id === row.userId);
    if (!user || user.status !== "active") return errRes("ACCESS_DENIED", "The approving account is not active.", requestId);
    const { secret, prefix, hash } = await newBearerToken();
    const tokenRow = {
      id: newId("tok"),
      userId: user.id,
      name: row.clientName || "cli-device",
      prefix,
      tokenHash: hash,
      scopes: ["tunnel", "api"],
      createdAt: now,
      expiresAt: null as number | null,
      lastUsedAt: null as number | null,
      revokedAt: null as number | null,
    };
    store.db.tokens.push(tokenRow);
    row.status = "consumed";
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "device.token", target: tokenRow.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, {
      access_token: secret,
      token_type: "Bearer",
      prefix,
      token: { id: tokenRow.id, name: tokenRow.name },
      user: { id: user.id, username: user.username },
      warning: "Store this secret now. It cannot be retrieved again.",
    }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/device/verify") {
    const ctx = await resolveAuth(store, req);
    if (!ctx.user) return errRes("NOT_AUTHENTICATED", "Log in first, then approve the device.", requestId);
    if (ctx.user.status === "pending") return errRes("ACCOUNT_PENDING", "Account is pending administrator approval.", requestId);
    if (ctx.user.status !== "active") return errRes("ACCOUNT_SUSPENDED", "Account is suspended.", requestId);
    const body = await readJsonBody(req, 4096);
    const action = body.action === "approve" || body.action === "deny" || body.action === "check" ? body.action : null;
    const code = typeof body.user_code === "string" ? normalizeUserCode(body.user_code) : "";
    if (!action || code.length !== 8) return errRes("BAD_REQUEST", "user_code (8 chars) and action (check|approve|deny) are required.", requestId);
    const row = store.db.deviceAuths.find((d) => d.userCode === code);
    if (!row) return errRes("INVALID_DEVICE_CODE", "Unknown code. Check the characters and try again.", requestId);
    if (row.expiresAt <= Date.now()) return errRes("DEVICE_CODE_EXPIRED", "This code has expired. Run `tmin login` again.", requestId);
    if (row.status !== "pending") return errRes("CONFLICT", "This request has already been processed.", requestId);
    if (action === "check") {
      return jsonRes(200, { ok: true, status: row.status, clientName: row.clientName, createdAt: row.createdAt, expiresAt: row.expiresAt }, requestId);
    }
    if (action === "approve") {
      row.status = "approved";
      row.userId = ctx.user.id;
    } else {
      row.status = "denied";
    }
    row.approvedAt = Date.now();
    audit(store, { actorId: ctx.user.id, actor: ctx.user.usernameLower, action: action === "approve" ? "device.approve" : "device.deny", target: `${row.id}:${row.clientName}`, result: "ok", ip });
    store.flush();
    return jsonRes(200, { ok: true, status: row.status, clientName: row.clientName }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/totp/setup") {
    const ctx = await resolveAuth(store, req);
    const user = requireActiveUser(ctx);
    requireScope(ctx, "api");
    if (user.totp?.enabled) return errRes("CONFLICT", "Two-factor authentication is already enabled. Disable it first.", requestId);
    const secret = generateTotpSecret();
    const now = Date.now();
    user.totp = { secret, enabled: false, createdAt: now };
    user.updatedAt = now;
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "auth.totp.setup", target: user.id, result: "ok", ip });
    store.flush();
    return jsonRes(200, { secret, otpauthUrl: buildOtpAuthUri("tmin", user.usernameLower, secret), issuer: "tmin", account: user.usernameLower }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/totp/verify") {
    const ctx = await resolveAuth(store, req);
    const user = requireActiveUser(ctx);
    requireScope(ctx, "api");
    if (!user.totp?.secret) return errRes("BAD_REQUEST", "Run TOTP setup first.", requestId);
    const body = await readJsonBody(req, 4096);
    if (!(await verifyTotpCode(user.totp.secret, body.code))) {
      return errRes("INVALID_CREDENTIALS", "Invalid verification code.", requestId);
    }
    user.totp.enabled = true;
    user.updatedAt = Date.now();
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "auth.totp.enable", target: user.id, result: "ok", ip });
    pushWorkerNotification(store, user.id, "totp.enabled", "2FA enabled", "Two-factor authentication (TOTP) was enabled on your account.");
    store.flush();
    return jsonRes(200, { ok: true, totpEnabled: true }, requestId);
  }

  if (method === "POST" && pathname === "/api/v1/auth/totp/disable") {
    const ctx = await resolveAuth(store, req);
    const user = requireActiveUser(ctx);
    requireScope(ctx, "api");
    if (!user.totp?.enabled) return errRes("BAD_REQUEST", "Two-factor authentication is not enabled.", requestId);
    const body = await readJsonBody(req, 4096);
    const code = typeof body.code === "string" ? body.code : "";
    const pw = typeof body.password === "string" ? body.password : "";
    const codeOk = code ? await verifyTotpCode(user.totp.secret, code) : false;
    const pwOk = pw ? await verifyPassword(pw, user.passwordHash) : false;
    if (!codeOk && !pwOk) return errRes("INVALID_CREDENTIALS", "Valid TOTP code or password is required to disable 2FA.", requestId);
    delete user.totp;
    user.updatedAt = Date.now();
    audit(store, { actorId: user.id, actor: user.usernameLower, action: "auth.totp.disable", target: user.id, result: "ok", ip });
    pushWorkerNotification(store, user.id, "totp.disabled", "2FA disabled", "Two-factor authentication (TOTP) was disabled on your account.");
    store.flush();
    return jsonRes(200, { ok: true, totpEnabled: false }, requestId);
  }

  return null;
}

export function authErr(e: unknown, requestId: string): Response {
  const code = ((e as { code?: string }).code || "INTERNAL_ERROR") as ErrorCode;
  return errRes(code, (e as Error).message || "Request failed.", requestId);
}
