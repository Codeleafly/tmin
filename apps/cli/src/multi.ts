/**
 * Multi-tunnel orchestration: `tmin multi`, `tmin up`, `tmin init`.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { CliConfig } from "./config";
import { runHttpTunnel } from "./forward";
import { runTcpTunnel } from "./tcp";

export interface ManifestTunnel {
  name?: string;
  proto?: "http" | "http2" | "tcp";
  port: number;
  slot?: number;
  host?: string;
  anonymous?: boolean;
}

export interface TunnelManifest {
  tunnels: ManifestTunnel[];
}

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

function has(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.includes(a));
}

async function runMany(cfg: CliConfig, entries: ManifestTunnel[], json: boolean): Promise<number> {
  if (entries.length === 0) {
    console.error("No tunnels configured.");
    return 2;
  }
  const usedSlots = new Set<number>();
  for (const e of entries) {
    if (!Number.isInteger(e.port) || e.port < 1 || e.port > 65535) {
      console.error(`Invalid port in tunnel entry: ${e.port}`);
      return 2;
    }
    const proto = e.proto || "http";
    if (proto !== "http" && proto !== "http2" && proto !== "tcp") {
      console.error(`Unsupported proto "${proto}". Use http, http2, or tcp.`);
      return 2;
    }
    if (proto !== "tcp") {
      const slot = e.slot ?? 1;
      if (!Number.isInteger(slot) || slot < 1 || slot > 10) {
        console.error(`Invalid slot ${slot}. Use 1..10.`);
        return 2;
      }
      if (usedSlots.has(slot)) {
        console.error(`Duplicate slot ${slot} in multi-tunnel configuration.`);
        return 2;
      }
      usedSlots.add(slot);
    }
  }

  const ac = new AbortController();
  const stop = () => ac.abort();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  try {
    const codes = await Promise.all(
      entries.map((e) => {
        const proto = e.proto || "http";
        const host = e.host || "127.0.0.1";
        if (proto === "tcp") {
          return runTcpTunnel(cfg, { port: e.port, anonymous: !!e.anonymous, targetHost: host, json, signal: ac.signal });
        }
        return runHttpTunnel(cfg, {
          port: e.port,
          slot: e.slot ?? 1,
          anonymous: !!e.anonymous,
          targetHost: host,
          json,
          http2: proto === "http2",
          signal: ac.signal,
        });
      }),
    );
    return codes.find((c) => c !== 0) ?? 0;
  } finally {
    process.off("SIGINT", stop);
    process.off("SIGTERM", stop);
  }
}

export async function multiCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const specRaw = rest.find((a) => !a.startsWith("-"));
  if (!specRaw) {
    console.error("Usage: tmin multi <port1,port2,...> [--start-slot 1] [--target-host 127.0.0.1] [--anonymous] [--json]");
    return 2;
  }
  let nextSlot = Number(pick(rest, "--start-slot") || "1");
  const targetHost = pick(rest, "--target-host") || "127.0.0.1";
  const anonymous = has(rest, "--anonymous", "--anon");

  const parts = specRaw.split(",").map((s) => s.trim()).filter(Boolean);
  const entries: ManifestTunnel[] = [];
  for (const part of parts) {
    const segs = part.split(":");
    let proto: "http" | "http2" | "tcp" = "http";
    let portStr = "";
    let slotStr: string | undefined;
    if (segs[0] === "http" || segs[0] === "http2" || segs[0] === "tcp") {
      proto = segs[0];
      portStr = segs[1] || "";
      slotStr = segs[2];
    } else {
      portStr = segs[0] || "";
      slotStr = segs[1];
    }
    const port = Number(portStr);
    if (proto === "tcp") {
      entries.push({ proto, port, host: targetHost, anonymous });
    } else {
      const slot = slotStr ? Number(slotStr) : nextSlot++;
      entries.push({ proto, port, slot, host: targetHost, anonymous });
    }
  }
  return runMany(cfg, entries, json);
}

export async function initCommand(rest: string[], json: boolean): Promise<number> {
  const file = path.resolve(process.cwd(), pick(rest, "--file", "-f") || "tmin.json");
  const force = has(rest, "--force");
  if (!force) {
    try {
      await fs.access(file);
      console.error(`${file} already exists. Use --force to overwrite.`);
      return 1;
    } catch {
      undefined;
    }
  }
  const sample: TunnelManifest = {
    tunnels: [
      { name: "web", proto: "http", port: 3000, slot: 1, host: "127.0.0.1" },
      { name: "api", proto: "http", port: 4000, slot: 2, host: "127.0.0.1" },
    ],
  };
  await fs.writeFile(file, JSON.stringify(sample, null, 2) + "\n", "utf8");
  if (json) console.log(JSON.stringify({ ok: true, file, manifest: sample }));
  else console.log(`Created ${file}. Run \`tmin up\` to start all tunnels.`);
  return 0;
}

export async function upCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  const file = path.resolve(process.cwd(), pick(rest, "--file", "-f") || "tmin.json");
  let raw: string;
  try {
    raw = await fs.readFile(file, "utf8");
  } catch {
    console.error(`Cannot read ${file}. Run \`tmin init\` to create one.`);
    return 1;
  }
  let parsed: TunnelManifest;
  try {
    parsed = JSON.parse(raw) as TunnelManifest;
  } catch {
    console.error(`Invalid JSON in ${file}.`);
    return 2;
  }
  if (!parsed || !Array.isArray(parsed.tunnels)) {
    console.error(`Manifest ${file} must contain a "tunnels" array.`);
    return 2;
  }
  return runMany(cfg, parsed.tunnels, json);
}
