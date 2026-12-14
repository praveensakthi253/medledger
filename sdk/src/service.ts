import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import type pg from "pg";
import { AuditKit, type AuditKitOptions } from "./kit.ts";
import { sha256Hex } from "./hash.ts";
import { exportStream } from "./export.ts";

export interface ServiceOptions extends AuditKitOptions {
  pool: pg.Pool;
  /** Key that authorises tenant provisioning (POST /v1/tenants). Required to create tenants. */
  adminKey?: string;
  /** Requests per minute per API key. Default 600. */
  rateLimitPerMinute?: number;
}

interface Tenant {
  id: string;
  name: string;
  disabled: boolean;
}

class HttpError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const MAX_BODY = 256 * 1024;

async function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  const type = (req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (type && type !== "application/json") throw new HttpError(415, "Content-Type must be application/json");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new HttpError(413, "request body too large");
    chunks.push(c as Buffer);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
}

function send(res: ServerResponse, status: number, body: unknown): void {
  const data = body === undefined ? "" : JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  res.end(data);
}

function bearer(req: IncomingMessage): string | null {
  const h = req.headers.authorization ?? "";
  return h.startsWith("Bearer ") ? h.slice(7).trim() : null;
}

/** Constant-time compare of two secrets given as strings. */
function secretEquals(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function str(b: Record<string, unknown>, key: string, max: number, min = 1): string {
  const v = b[key];
  if (typeof v !== "string") throw new HttpError(400, `${key} must be a string`);
  const t = v.trim();
  if (t.length < min || t.length > max) throw new HttpError(400, `${key} must be ${min}-${max} characters`);
  return t;
}

/**
 * The hosted Audit Kit API. One deployment serves many tenants; each tenant's
 * events live in their own stream (= tenant id) and are billed by volume.
 *
 *   POST /v1/tenants           (admin key)  -> create a tenant, returns its API key once
 *   POST /v1/events            (api key)    -> append an event
 *   POST /v1/checkpoints       (api key)    -> sign the stream head
 *   GET  /v1/verify            (api key)    -> integrity report
 *   GET  /v1/events            (api key)    -> list events
 *   GET  /v1/usage             (api key)    -> event count (billing)
 *   GET  /healthz                           -> liveness
 */
export function createAuditService(opts: ServiceOptions): Server {
  const { pool } = opts;
  const kit = new AuditKit(pool, opts);
  const publicKeyPem = opts.signingPublicKey ? (opts.signingPublicKey.export({ type: "spki", format: "pem" }) as string) : null;
  const perMinute = opts.rateLimitPerMinute ?? 600;
  const buckets = new Map<string, { count: number; resetAt: number }>();

  function rateLimit(keyHash: string): void {
    const now = Date.now();
    const b = buckets.get(keyHash);
    if (!b || now >= b.resetAt) {
      buckets.set(keyHash, { count: 1, resetAt: now + 60_000 });
      return;
    }
    if (b.count >= perMinute) throw new HttpError(429, "rate limit exceeded");
    b.count++;
  }

  async function authTenant(req: IncomingMessage): Promise<{ tenant: Tenant; keyHash: string }> {
    const key = bearer(req);
    if (!key) throw new HttpError(401, "missing API key");
    const keyHash = sha256Hex(key);
    rateLimit(keyHash);
    const { rows } = await pool.query<Tenant & { disabled: boolean }>(
      "SELECT id, name, disabled FROM audit_tenants WHERE api_key_hash = $1",
      [keyHash],
    );
    if (!rows[0]) throw new HttpError(401, "invalid API key");
    if (rows[0].disabled) throw new HttpError(403, "tenant disabled");
    return { tenant: rows[0], keyHash };
  }

  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const method = req.method ?? "GET";
    const path = url.pathname;

    try {
      if (method === "GET" && path === "/healthz") return send(res, 200, { ok: true });

      // ── Tenant provisioning (admin only) ──
      if (method === "POST" && path === "/v1/tenants") {
        if (!opts.adminKey) throw new HttpError(503, "tenant provisioning is disabled");
        const given = bearer(req);
        if (!given || !secretEquals(given, opts.adminKey)) throw new HttpError(401, "invalid admin key");
        const b = await readJson(req);
        const name = str(b, "name", 100);
        const id = (b.id ? str(b, "id", 64) : `t_${randomBytes(8).toString("hex")}`).toLowerCase();
        if (!/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(id)) throw new HttpError(400, "invalid tenant id");
        const apiKey = `mlk_${randomBytes(24).toString("base64url")}`;
        try {
          await pool.query("INSERT INTO audit_tenants (id, name, api_key_hash) VALUES ($1, $2, $3)", [id, name, sha256Hex(apiKey)]);
        } catch (err) {
          if (typeof err === "object" && err && "code" in err && (err as { code: string }).code === "23505") {
            throw new HttpError(409, "tenant id already exists");
          }
          throw err;
        }
        // The key is shown once and never stored in the clear.
        return send(res, 201, { id, name, apiKey, note: "Store this API key now; it cannot be retrieved later." });
      }

      // ── Tenant-scoped endpoints ──
      if (path === "/v1/events" && method === "POST") {
        const { tenant } = await authTenant(req);
        const b = await readJson(req);
        const event = await kit.append(tenant.id, {
          kind: str(b, "kind", 100),
          actor: str(b, "actor", 200),
          subject: str(b, "subject", 200),
          payload: b.payload === undefined ? {} : (b.payload as Record<string, unknown>),
        });
        return send(res, 201, { seq: event.seq, ts: event.ts, hash: event.hash });
      }

      if (path === "/v1/events" && method === "GET") {
        const { tenant } = await authTenant(req);
        const from = Math.max(Number(url.searchParams.get("from")) || 1, 1);
        const to = Number(url.searchParams.get("to")) || undefined;
        const events = await kit.events(tenant.id, from, to);
        return send(res, 200, { stream: tenant.id, events: events.slice(0, 1000) });
      }

      if (path === "/v1/checkpoints" && method === "POST") {
        const { tenant } = await authTenant(req);
        const cp = await kit.checkpoint(tenant.id);
        if (!cp) throw new HttpError(409, "stream is empty; nothing to checkpoint");
        return send(res, 201, cp);
      }

      if (path === "/v1/verify" && method === "GET") {
        const { tenant } = await authTenant(req);
        return send(res, 200, await kit.verify(tenant.id));
      }

      // Downloadable evidence bundle for independent (trustless) verification.
      if (path === "/v1/export" && method === "GET") {
        const { tenant } = await authTenant(req);
        if (!publicKeyPem) throw new HttpError(503, "this server has no checkpoint public key configured");
        const bundle = await exportStream(kit.store, tenant.id, publicKeyPem);
        res.setHeader("Content-Disposition", `attachment; filename="medledger-evidence-${tenant.id}.json"`);
        return send(res, 200, bundle);
      }

      if (path === "/v1/usage" && method === "GET") {
        const { tenant } = await authTenant(req);
        const events = await kit.events(tenant.id);
        return send(res, 200, { stream: tenant.id, events: events.length });
      }

      throw new HttpError(404, "not found");
    } catch (err) {
      if (err instanceof HttpError) {
        send(res, err.status, { error: err.message });
      } else if (typeof err === "object" && err && "message" in err && String((err as Error).message).includes("needs signingKey")) {
        send(res, 503, { error: "checkpointing is not configured on this server" });
      } else {
        console.error(err);
        send(res, 500, { error: "internal error" });
      }
    }
  });
}
