/**
 * `tmin serve <dir>` — built-in static directory HTTP server + tunnel in one command.
 */
import { createServer } from "node:http";
import { promises as fs, statSync } from "node:fs";
import * as path from "node:path";
import type { CliConfig } from "./config";
import { runHttpTunnel } from "./forward";

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".htm": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".woff2": "font/woff2",
};

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

function has(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.includes(a));
}

export async function serveCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const dirArg = rest.find((a) => !a.startsWith("-")) || ".";
  const root = path.resolve(process.cwd(), dirArg);
  try {
    const st = statSync(root);
    if (!st.isDirectory()) {
      console.error(`Not a directory: ${root}`);
      return 2;
    }
  } catch {
    console.error(`Directory not found: ${root}`);
    return 2;
  }

  const localPort = Number(pick(rest, "--port", "-p") || "0");
  if (!Number.isInteger(localPort) || localPort < 0 || localPort > 65535) {
    console.error("Invalid --port. Use 0..65535.");
    return 2;
  }
  const slot = Number(pick(rest, "--slot") || "1");
  const anonymous = has(rest, "--anonymous", "--anon");
  const spa = has(rest, "--spa");

  const server = createServer((req, res) => {
    void (async () => {
      const method = (req.method || "GET").toUpperCase();
      if (method !== "GET" && method !== "HEAD") {
        res.writeHead(405, { "content-type": "text/plain" });
        res.end("Method Not Allowed");
        return;
      }
      let reqPath = (req.url || "/").split("?")[0];
      try {
        reqPath = decodeURIComponent(reqPath);
      } catch {
        res.writeHead(400, { "content-type": "text/plain" });
        res.end("Bad Request");
        return;
      }
      const rel = reqPath.replace(/^\/+/, "");
      let target = path.resolve(root, rel);
      if (target !== root && !target.startsWith(root + path.sep)) {
        res.writeHead(403, { "content-type": "text/plain" });
        res.end("Forbidden");
        return;
      }
      const tryServe = async (filePath: string): Promise<boolean> => {
        try {
          const st = await fs.stat(filePath);
          const finalPath = st.isDirectory() ? path.join(filePath, "index.html") : filePath;
          const fst = st.isDirectory() ? await fs.stat(finalPath) : st;
          if (!fst.isFile()) return false;
          const ext = path.extname(finalPath).toLowerCase();
          const data = await fs.readFile(finalPath);
          res.writeHead(200, {
            "content-type": MIME[ext] || "application/octet-stream",
            "content-length": data.length,
            "x-content-type-options": "nosniff",
            "cache-control": "no-cache",
          });
          if (method === "HEAD") res.end();
          else res.end(data);
          return true;
        } catch {
          return false;
        }
      };

      if (await tryServe(target)) return;
      if (spa && (await tryServe(path.join(root, "index.html")))) return;
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("Not Found");
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500);
      res.end("Internal Error");
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(localPort, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });

  const bound = server.address();
  const actualPort = typeof bound === "object" && bound ? bound.port : localPort;
  if (json) {
    console.log(JSON.stringify({ event: "serving", dir: root, localUrl: `http://127.0.0.1:${actualPort}`, spa }));
  } else {
    console.log(`Serving ${root} on http://127.0.0.1:${actualPort}`);
  }

  const ac = new AbortController();
  const stop = () => ac.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    return await runHttpTunnel(cfg, {
      port: actualPort,
      slot,
      anonymous,
      targetHost: "127.0.0.1",
      json,
      signal: ac.signal,
    });
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
    server.closeAllConnections?.();
    await new Promise<void>((r) => server.close(() => r()));
  }
}
