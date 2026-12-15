/**
 * Segment-aware route parsing.
 * Route forms: /<username> | /<username>/2 .. /<username>/10 [/rest...]
 * Never substring-match: "/myapp2" is NOT "/myapp" + slot.
 */

export interface ParsedRoute {
  username: string;
  slot: number; // 1..10
  rest: string; // forwarded sub-path, always starts with "/" 
}

export const MAX_SLOTS = 10;
export const ALL_SLOTS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] as const;

export function parsePublicPath(pathname: string): ParsedRoute | null {
  // pathname must already be decoded-safe split; we handle encoding defensively.
  if (!pathname.startsWith("/")) return null;
  const withoutQuery = pathname.split("?")[0];
  // Collapse duplicate slashes but keep trailing-slash info.
  const cleaned = withoutQuery.replace(/\/{2,}/g, "/");
  const segs = cleaned.split("/").filter((s) => s.length > 0);
  if (segs.length === 0) return null;
  const username = segs[0].toLowerCase();
  if (!username) return null;
  let slot = 1;
  let restStart = 1;
  if (segs.length >= 2 && /^(?:[2-9]|10)$/.test(segs[1])) {
    slot = Number(segs[1]);
    restStart = 2;
  }
  if (slot < 1 || slot > MAX_SLOTS) return null;
  const rest = "/" + segs.slice(restStart).join("/");
  return { username, slot, rest: rest === "/" ? "/" : rest };
}

export function routePathFor(username: string, slot: number): string {
  const u = username.toLowerCase();
  return slot === 1 ? `/${u}` : `/${u}/${slot}`;
}

export function publicUrlFor(baseUrl: string, username: string, slot: number): string {
  return baseUrl.replace(/\/$/, "") + routePathFor(username, slot);
}

export function isSlot(n: unknown): n is number {
  return typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= MAX_SLOTS;
}

const SLUG_RE = /^[a-z][a-z0-9_-]{1,31}$/;

/** Custom route slug: starts with a lowercase letter (never collides with numeric slots 1..10), 2..32 chars. */
export function isValidSlug(s: unknown): s is string {
  return typeof s === "string" && SLUG_RE.test(s) && !s.endsWith("-") && !s.endsWith("_");
}

export function normalizeSlug(raw: string): string {
  return raw.trim().toLowerCase();
}

export function generateRandomSlug(): string {
  const bytes = new Uint8Array(4);
  globalThis.crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return `r-${hex}`;
}

export function slugUrlFor(baseUrl: string, username: string, slug: string): string {
  return `${baseUrl.replace(/\/$/, "")}/${username.toLowerCase()}/${slug.toLowerCase()}`;
}

export interface SlugRoutable {
  slot: number;
  slug?: string | null;
}

/**
 * Segment-aware route resolution supporting both numeric slots (`/<user>/2`)
 * and custom slug aliases (`/<user>/<slug>`), falling back to slot 1 (`/<user>`).
 */
export function resolveUserRoute<T extends SlugRoutable>(
  pathname: string,
  userRoutes: T[],
): { route: T | null; slot: number; rest: string; matchedBySlug: boolean } | null {
  if (!pathname.startsWith("/")) return null;
  const withoutQuery = pathname.split("?")[0];
  const cleaned = withoutQuery.replace(/\/{2,}/g, "/");
  const segs = cleaned.split("/").filter((s) => s.length > 0);
  if (segs.length === 0) return null;
  if (segs.length >= 2) {
    if (/^(?:[2-9]|10)$/.test(segs[1])) {
      const slot = Number(segs[1]);
      const route = userRoutes.find((r) => r.slot === slot) ?? null;
      const rest = "/" + segs.slice(2).join("/");
      return { route, slot, rest: rest === "/" ? "/" : rest, matchedBySlug: false };
    }
    const candidate = segs[1].toLowerCase();
    const bySlug = userRoutes.find((r) => r.slug && r.slug.toLowerCase() === candidate);
    if (bySlug) {
      const rest = "/" + segs.slice(2).join("/");
      return { route: bySlug, slot: bySlug.slot, rest: rest === "/" ? "/" : rest, matchedBySlug: true };
    }
  }
  const slot1 = userRoutes.find((r) => r.slot === 1) ?? null;
  const rest = "/" + segs.slice(1).join("/");
  return { route: slot1, slot: 1, rest: rest === "/" ? "/" : rest, matchedBySlug: false };
}
