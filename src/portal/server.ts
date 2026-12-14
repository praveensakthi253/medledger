import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { sha256Hex } from "./auth.ts";
import { asUser } from "./db.ts";
import { HttpError, parseCookies, readJsonBody, sendJson, type Ctx, type SessionUser } from "./http.ts";
import { buildRouter, type PortalDeps } from "./routes.ts";

const PUBLIC_DIR = fileURLToPath(new URL("../../public/", import.meta.url));

// Fixed allow-list: no path from the URL ever reaches the filesystem.
const STATIC: Record<string, { file: string; type: string }> = {
  "/": { file: "index.html", type: "text/html; charset=utf-8" },
  "/app.js": { file: "app.js", type: "text/javascript; charset=utf-8" },
  "/styles.css": { file: "styles.css", type: "text/css; charset=utf-8" },
};

function securityHeaders(res: ServerResponse, hsts: boolean): void {
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
      "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (hsts) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
}

async function resolveSession(deps: PortalDeps, token: string | undefined): Promise<SessionUser | null> {
  if (!token || token.length > 100) return null;
  const idle = deps.sessionIdleSeconds ?? 1800;
  const row = await asUser(deps.pool, null, async (c) =>
    (await c.query("SELECT * FROM session_resolve($1, $2)", [sha256Hex(token), idle])).rows[0],
  );
  return row ? { id: row.user_id, role: row.role, displayName: row.display_name, patientId: row.patient_id } : null;
}

function clientIp(req: IncomingMessage): string {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.length) return xff.split(",")[0].trim();
  return req.socket.remoteAddress ?? "";
}

export function createPortalServer(deps: PortalDeps): Server {
  const router = buildRouter(deps);

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    securityHeaders(res, deps.cookieSecure);
    const method = req.method ?? "GET";
    const url = new URL(req.url ?? "/", "http://localhost");

    try {
      const asset = STATIC[url.pathname];
      if (method === "GET" && asset) {
        const content = await readFile(PUBLIC_DIR + asset.file);
        res.writeHead(200, { "Content-Type": asset.type, "Cache-Control": "no-cache" });
        res.end(content);
        return;
      }

      const match = router.match(method, url.pathname);
      if (match === null) throw new HttpError(404, "not found");
      if (match === "method_not_allowed") throw new HttpError(405, "method not allowed");

      const changesState = method !== "GET" && method !== "HEAD";
      if (changesState) {
        // CSRF: if the browser says where the request came from, it must be us.
        const origin = req.headers.origin;
        if (origin && origin !== `${deps.cookieSecure ? "https" : "http"}://${req.headers.host}`) {
          throw new HttpError(403, "cross-origin request rejected");
        }
      }

      const cookies = parseCookies(req.headers.cookie);
      const ctx: Ctx = {
        req,
        method,
        path: url.pathname,
        ip: clientIp(req),
        params: match.params,
        query: url.searchParams,
        body: changesState && method !== "DELETE" ? await readJsonBody(req) : undefined,
        cookies,
        user: await resolveSession(deps, cookies.sid),
        headers: {},
      };

      const out = await match.handler(ctx);
      const isReply = typeof out === "object" && out !== null && "status" in out && typeof (out as { status: unknown }).status === "number";
      const status = isReply ? (out as { status: number }).status : 200;
      const body = isReply ? (out as { body?: unknown }).body : out;
      if (status === 204) {
        res.writeHead(204, { ...ctx.headers, "Cache-Control": "no-store" });
        res.end();
      } else {
        sendJson(res, status, body, ctx.headers);
      }
    } catch (err) {
      if (err instanceof HttpError) {
        sendJson(res, err.status, { error: err.message });
      } else {
        // Never send internal error details (SQL, stack traces) to the client.
        console.error(err);
        sendJson(res, 500, { error: "internal error" });
      }
    }
  });
}
