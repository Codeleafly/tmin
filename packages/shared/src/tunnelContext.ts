/**
 * Shared browser-navigation helpers for tunnel root canonicalization,
 * root-relative redirect rewriting, and tunnel Referer/context resolution.
 * Zero Node/external deps (shared by Node server and Cloudflare Worker).
 */
import { resolveUserRoute } from "./routes";

export const TUNNEL_CTX_COOKIE = "tmin_tunnel_ctx";

export function isBrowserNavigation(
  accept: string | null | undefined,
  secFetchMode: string | null | undefined,
): boolean {
  if (secFetchMode && secFetchMode.toLowerCase() === "navigate") return true;
  return typeof accept === "string" && accept.toLowerCase().includes("text/html");
}

export function rewriteTunnelLocation(location: string, publicPrefix: string): string {
  if (!location || !location.startsWith("/") || location.startsWith("//")) return location;
  if (location === publicPrefix || location.startsWith(publicPrefix + "/")) return location;
  return `${publicPrefix}${location}`;
}

export function publicRoutePrefixFor(
  username: string,
  slot: number,
  slug: string | null | undefined,
  matchedBySlug: boolean,
): string {
  const u = username.toLowerCase();
  if (u.startsWith("a-")) return `/${u}`;
  if (matchedBySlug && slug) return `/${u}/${slug.toLowerCase()}`;
  return slot === 1 ? `/${u}` : `/${u}/${slot}`;
}

export function extractSameOriginRefererPath(
  referer: string | null | undefined,
  reqHost: string | null | undefined,
): string | null {
  if (!referer) return null;
  try {
    const u = new URL(referer);
    if (reqHost && u.host.toLowerCase() !== reqHost.toLowerCase()) return null;
    return u.pathname;
  } catch {
    return null;
  }
}

export function resolveTunnelPrefixFromPath(
  pathname: string,
  routes: Array<{ usernameLower: string; slot: number; slug?: string | null }>,
  activeAnonTokens: string[],
  systemPrefixes: Set<string>,
): string | null {
  if (!pathname.startsWith("/")) return null;
  const cleaned = pathname.split("?")[0].replace(/\/{2,}/g, "/");
  const segs = cleaned.split("/").filter((s) => s.length > 0);
  if (segs.length === 0) return null;
  const first = segs[0].toLowerCase();
  if (systemPrefixes.has(first)) return null;
  if (first.startsWith("a-")) {
    return activeAnonTokens.includes(first) ? `/${first}` : null;
  }
  const userRoutes = routes.filter((r) => r.usernameLower === first);
  if (userRoutes.length === 0) return null;
  const res = resolveUserRoute(cleaned, userRoutes);
  if (!res || !res.route) return null;
  return publicRoutePrefixFor(first, res.slot, res.route.slug, res.matchedBySlug);
}

export function buildTunnelCtxCookie(publicPrefix: string): string {
  return `${TUNNEL_CTX_COOKIE}=${encodeURIComponent(publicPrefix)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=300`;
}
