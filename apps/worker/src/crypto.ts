/** Web Crypto utilities for Cloudflare Workers (zero external deps). */

const enc = new TextEncoder();

function toHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}

function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) {
    bin += String.fromCharCode(...bytes.subarray(i, i + CH));
  }
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  crypto.getRandomValues(b);
  return b;
}

export async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return toHex(new Uint8Array(buf));
}

export async function hmacSha256Hex(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return toHex(new Uint8Array(sig));
}

export function timingSafeEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const PBKDF2_ITERS = 100_000;

export async function hashPassword(password: string): Promise<string> {
  if (password.length < 8) throw new Error("Password must be at least 8 characters.");
  if (password.length > 256) throw new Error("Password too long.");
  const salt = randomBytes(16);
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: PBKDF2_ITERS, hash: "SHA-256" }, key, 256);
  return `pbkdf2$v1$${PBKDF2_ITERS}$${toHex(salt)}$${toHex(new Uint8Array(bits))}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split("$");
  if (parts.length !== 5 || parts[0] !== "pbkdf2" || parts[1] !== "v1") return false;
  const iters = Number(parts[2]);
  if (!Number.isInteger(iters) || iters < 10_000 || iters > 500_000) return false;
  const salt = fromHex(parts[3]);
  const expected = parts[4];
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: iters, hash: "SHA-256" }, key, (expected.length / 2) * 8);
  return timingSafeEq(toHex(new Uint8Array(bits)), expected);
}

export async function newBearerToken(): Promise<{ secret: string; prefix: string; hash: string }> {
  const rand = toBase64Url(randomBytes(20));
  const secret = `tmin_${rand}`;
  const prefix = `tm_${rand.slice(0, 8)}`;
  return { secret, prefix, hash: await sha256Hex(secret) };
}

export async function newSessionToken(): Promise<{ secret: string; hash: string }> {
  const secret = toBase64Url(randomBytes(32));
  return { secret, hash: await sha256Hex(secret) };
}

export function anonPathToken(): string {
  return `a-${toHex(randomBytes(6))}`;
}

export function newId(prefix: string): string {
  return `${prefix}_${toHex(randomBytes(8))}`;
}

export function newRequestId(): string {
  return `req_${toHex(randomBytes(8))}`;
}

export async function ipHash(ip: string, pepper: string): Promise<string> {
  return (await hmacSha256Hex(pepper || "tmin-pepper", ip)).slice(0, 32);
}
