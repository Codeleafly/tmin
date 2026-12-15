/** Interactive terminal chat & quick send via /api/v1/chat/ws and REST. */
import * as readline from "node:readline";
import WebSocket from "ws";
import type { CliConfig } from "./config";
import { api } from "./api";

function pick(args: string[], ...names: string[]): string | null {
  for (let i = 0; i < args.length; i++) {
    if (names.includes(args[i]) && i + 1 < args.length) return args[i + 1];
  }
  return null;
}

export async function chatCommand(cfg: CliConfig, rest: string[], json: boolean): Promise<number> {
  if (!cfg.token) {
    console.error("Not logged in. Run `tmin login` first.");
    return 2;
  }
  let room = (pick(rest, "--room", "-r") || "general").trim().toLowerCase();
  const sendText = pick(rest, "--send", "-s");
  if (sendText !== null) {
    const r = await api<{ message: { id: string; room: string; username: string; text: string; at: number } }>(
      cfg,
      "POST",
      "/api/v1/chat/messages",
      { room, text: sendText },
    );
    if (json) console.log(JSON.stringify(r.data));
    else console.log(`[${r.data.message.room}] ${r.data.message.username}: ${r.data.message.text}`);
    return 0;
  }

  const u = new URL(cfg.server.replace(/\/$/, "") + "/api/v1/chat/ws");
  u.protocol = u.protocol === "https:" ? "wss:" : "ws:";
  u.searchParams.set("room", room);
  u.searchParams.set("token", cfg.token);

  return new Promise<number>((resolve) => {
    const ws = new WebSocket(u.toString());
    let rl: readline.Interface | null = null;
    let done = false;

    const finish = (code: number) => {
      if (done) return;
      done = true;
      try { rl?.close(); } catch { undefined; }
      try { if (ws.readyState <= 1) ws.close(); } catch { undefined; }
      resolve(code);
    };

    const printMsg = (m: { at: number; room: string; username: string; role: string; text: string }) => {
      const ts = new Date(m.at).toTimeString().slice(0, 8);
      const badge = m.role === "admin" ? " [admin]" : "";
      if (json) console.log(JSON.stringify(m));
      else console.log(`[${ts}] ${m.room} <${m.username}${badge}> ${m.text}`);
    };

    ws.on("open", () => {
      if (!json) {
        console.log(`Connected to tmin chat (${room}). Type /room <name> to switch, /quit to exit.`);
        rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: "> " });
        rl.prompt();
        rl.on("line", (line) => {
          const text = line.trim();
          if (!text) {
            rl?.prompt();
            return;
          }
          if (text === "/quit" || text === "/exit") {
            finish(0);
            return;
          }
          if (text.startsWith("/room ")) {
            room = text.slice(6).trim().toLowerCase() || "general";
            ws.send(JSON.stringify({ type: "join", room }));
            rl?.prompt();
            return;
          }
          ws.send(JSON.stringify({ type: "message", room, text }));
          rl?.prompt();
        });
        rl.on("close", () => finish(0));
      }
    });

    ws.on("message", (raw) => {
      try {
        const f = JSON.parse(String(raw)) as {
          type: string;
          room?: string;
          messages?: Array<{ at: number; room: string; username: string; role: string; text: string }>;
          message?: { at: number; room: string; username: string; role: string; text: string } | string;
          users?: string[];
          text?: string;
        };
        if (f.type === "history" && Array.isArray(f.messages)) {
          if (!json) console.log(`--- ${f.room} (${f.messages.length} recent) ---`);
          for (const m of f.messages) printMsg(m);
          rl?.prompt(true);
        } else if (f.type === "message" && f.message && typeof f.message === "object") {
          printMsg(f.message);
          rl?.prompt(true);
        } else if (f.type === "error") {
          console.error(`Chat error: ${typeof f.message === "string" ? f.message : (f.text || "unknown")}`);
        }
      } catch {
        undefined;
      }
    });

    ws.on("close", () => finish(0));
    ws.on("error", (err) => {
      console.error(`Chat connection error: ${err.message}`);
      finish(1);
    });
  });
}
