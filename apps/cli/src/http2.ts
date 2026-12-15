/**
 * HTTP/2 (cleartext h2c) local forwarder for `tmin http2` / `tmin http --http2`.
 * Reuses a multiplexed ClientHttp2Session per target and translates HTTP/1.1
 * hop-by-hop headers cleanly while preserving multi-value Set-Cookie headers.
 */
import * as http2 from "node:http2";
import type WebSocket from "ws";

const H2_FORBIDDEN = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "http2-settings",
  "host",
  "content-length",
  "x-request-id",
]);

export class H2Forwarder {
  private session: http2.ClientHttp2Session | null = null;
  private authority: string;

  constructor(private targetHost: string, private port: number) {
    this.authority = `http://${targetHost}:${port}`;
  }

  private getSession(): http2.ClientHttp2Session {
    if (this.session && !this.session.destroyed && !this.session.closed) {
      return this.session;
    }
    const sess = http2.connect(this.authority);
    sess.on("error", () => {
      if (this.session === sess) this.session = null;
    });
    sess.on("close", () => {
      if (this.session === sess) this.session = null;
    });
    this.session = sess;
    return sess;
  }

  close(): void {
    if (this.session && !this.session.destroyed) {
      try {
        this.session.close();
        this.session.destroy();
      } catch {
        undefined;
      }
    }
    this.session = null;
  }

  async forward(
    sock: WebSocket,
    requestId: string,
    head: { method: string; path: string; headers: Record<string, string> },
    body: Buffer,
  ): Promise<void> {
    let sess: http2.ClientHttp2Session;
    try {
      sess = this.getSession();
    } catch {
      if (sock.readyState === 1) {
        sock.send(JSON.stringify({ type: "response_error", requestId, code: "UPSTREAM_UNAVAILABLE", message: "Local HTTP/2 app unavailable" }));
      }
      return;
    }

    const reqHeaders: http2.OutgoingHttpHeaders = {
      ":method": head.method,
      ":path": head.path,
    };
    if (head.headers.host) reqHeaders[":authority"] = head.headers.host;
    for (const [k, v] of Object.entries(head.headers)) {
      const lk = k.toLowerCase();
      if (lk.startsWith(":") || H2_FORBIDDEN.has(lk)) continue;
      reqHeaders[lk] = v;
    }
    if (body.length > 0) reqHeaders["content-length"] = String(body.length);

    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return false;
        settled = true;
        resolve();
        return true;
      };

      let stream: http2.ClientHttp2Stream;
      try {
        stream = sess.request(reqHeaders);
      } catch {
        if (done() && sock.readyState === 1) {
          sock.send(JSON.stringify({ type: "response_error", requestId, code: "UPSTREAM_UNAVAILABLE", message: "Local HTTP/2 app unavailable" }));
        }
        return;
      }

      stream.setTimeout(25_000, () => {
        try { stream.close(http2.constants.NGHTTP2_CANCEL); } catch { undefined; }
        if (done() && sock.readyState === 1) {
          sock.send(JSON.stringify({ type: "response_error", requestId, code: "GATEWAY_TIMEOUT", message: "Local HTTP/2 app timed out" }));
        }
      });

      stream.on("response", (resHeaders) => {
        const status = Number(resHeaders[":status"]) || 200;
        const outHeaders: Record<string, string> = {};
        let setCookies: string[] | undefined;
        for (const [k, v] of Object.entries(resHeaders)) {
          if (v === undefined || k.startsWith(":")) continue;
          const lk = k.toLowerCase();
          if (lk === "transfer-encoding" || lk === "connection") continue;
          if (lk === "set-cookie" && Array.isArray(v)) {
            if (v.length > 0) {
              setCookies = v.map(String);
              outHeaders[k] = setCookies[0];
            }
          } else {
            outHeaders[k] = Array.isArray(v) ? v.join(", ") : String(v);
          }
        }
        if (sock.readyState === 1) {
          sock.send(JSON.stringify({
            type: "response_head",
            requestId,
            status,
            headers: outHeaders,
            ...(setCookies && setCookies.length > 1 ? { setCookies } : {}),
          }));
        }
      });

      stream.on("data", (c: Buffer) => {
        if (settled || sock.readyState !== 1) return;
        for (let off = 0; off < c.length; off += 48 * 1024) {
          sock.send(JSON.stringify({
            type: "response_chunk",
            requestId,
            data: c.subarray(off, off + 48 * 1024).toString("base64"),
          }));
        }
      });

      stream.on("end", () => {
        if (done() && sock.readyState === 1) {
          sock.send(JSON.stringify({ type: "response_end", requestId }));
        }
      });

      stream.on("error", () => {
        if (done() && sock.readyState === 1) {
          sock.send(JSON.stringify({ type: "response_error", requestId, code: "UPSTREAM_UNAVAILABLE", message: "Local HTTP/2 app unavailable" }));
        }
      });

      if (body.length > 0) stream.write(body);
      stream.end();
    });
  }
}
