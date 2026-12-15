/**
 * `tmin update [--check] [--json]` — checks remote version via fetch and
 * updates a git checkout via `git pull --ff-only && npm install && npm run build`.
 */
import { existsSync, readFileSync } from "node:fs";
import * as path from "node:path";
import { execFileSync } from "node:child_process";

function findRepoRoot(): string | null {
  let cur = __dirname;
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(cur, "package.json");
    if (existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { name?: string };
        if (pkg.name === "tmin") return cur;
      } catch {
        undefined;
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return null;
}

function readPkgVersion(repoRoot: string): string {
  const pkg = JSON.parse(readFileSync(path.join(repoRoot, "package.json"), "utf8")) as { version?: string };
  return pkg.version || "0.0.0";
}

function compareSemver(a: string, b: string): number {
  const pa = a.replace(/^v/, "").split("-")[0].split(".").map((n) => Number(n) || 0);
  const pb = b.replace(/^v/, "").split("-")[0].split(".").map((n) => Number(n) || 0);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) > (pb[i] ?? 0)) return 1;
    if ((pa[i] ?? 0) < (pb[i] ?? 0)) return -1;
  }
  return 0;
}

function remotePackageUrl(repoRoot: string): string {
  if (process.env.TMIN_UPDATE_URL) return process.env.TMIN_UPDATE_URL;
  try {
    const origin = execFileSync("git", ["remote", "get-url", "origin"], { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const ghHttps = origin.match(/^https:\/\/github\.com\/([^/]+)\/([^/.]+)(?:\.git)?$/);
    if (ghHttps) return `https://raw.githubusercontent.com/${ghHttps[1]}/${ghHttps[2]}/main/package.json`;
    const ghSsh = origin.match(/^git@github\.com:([^/]+)\/([^/.]+)(?:\.git)?$/);
    if (ghSsh) return `https://raw.githubusercontent.com/${ghSsh[1]}/${ghSsh[2]}/main/package.json`;
  } catch {
    undefined;
  }
  return "https://raw.githubusercontent.com/Codeleafly/tmin/main/package.json";
}

async function fetchRemoteVersion(url: string): Promise<{ version: string | null; error?: string }> {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(8000), headers: { "user-agent": "tmin-cli" } });
    if (!res.ok) return { version: null, error: `HTTP ${res.status}` };
    const data = (await res.json()) as { version?: string };
    return { version: typeof data.version === "string" ? data.version : null };
  } catch (e: unknown) {
    return { version: null, error: (e as Error).message };
  }
}

export async function updateCommand(rest: string[], json: boolean, fallbackVersion: string): Promise<number> {
  const checkOnly = rest.includes("--check");
  const repoRoot = findRepoRoot();
  const currentVersion = repoRoot ? readPkgVersion(repoRoot) : fallbackVersion;
  const checkUrl = repoRoot ? remotePackageUrl(repoRoot) : (process.env.TMIN_UPDATE_URL || "https://raw.githubusercontent.com/Codeleafly/tmin/main/package.json");
  const remote = await fetchRemoteVersion(checkUrl);
  const updateAvailable = remote.version !== null && compareSemver(remote.version, currentVersion) > 0;

  if (checkOnly) {
    if (json) {
      console.log(JSON.stringify({
        ok: true,
        currentVersion,
        latestVersion: remote.version,
        updateAvailable,
        checkUrl,
        ...(remote.error ? { checkError: remote.error } : {}),
        repoRoot,
      }));
    } else {
      console.log(`Current version: ${currentVersion}`);
      if (remote.version) {
        console.log(`Latest version:  ${remote.version} (${updateAvailable ? "update available" : "up to date"})`);
      } else {
        console.log(`Could not check remote version (${remote.error || "unavailable"}).`);
      }
    }
    return 0;
  }

  if (!repoRoot || !existsSync(path.join(repoRoot, ".git"))) {
    const msg = "Auto-update requires a git checkout of tmin. Pull the repo manually and run `npm install && npm run build`.";
    if (json) console.log(JSON.stringify({ ok: false, error: msg, currentVersion, latestVersion: remote.version }));
    else console.error(msg);
    return 1;
  }

  try {
    const stdio = json ? "pipe" : "inherit";
    execFileSync("git", ["pull", "--ff-only"], { cwd: repoRoot, stdio });
    execFileSync("npm", ["install"], { cwd: repoRoot, stdio });
    execFileSync("npm", ["run", "build"], { cwd: repoRoot, stdio });
    const newVersion = readPkgVersion(repoRoot);
    if (json) {
      console.log(JSON.stringify({ ok: true, previousVersion: currentVersion, currentVersion: newVersion, updated: newVersion !== currentVersion }));
    } else {
      console.log(`tmin updated (${currentVersion} → ${newVersion}).`);
    }
    return 0;
  } catch (e: unknown) {
    const msg = `Update failed: ${(e as Error).message}`;
    if (json) console.log(JSON.stringify({ ok: false, error: msg, currentVersion }));
    else console.error(msg);
    return 1;
  }
}
