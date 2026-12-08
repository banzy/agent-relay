import { parseAddress } from "./address";
import { HANDLE, OWNER_KEY_SHAPE, adminCredential, parseOwnerKey } from "./bearer";
import { mintAgentToken, mintOwnerKey, secretsEqual, sha256Hex } from "./crypto";
import { logEvent, routeOf } from "./log";
import { fail, type Err } from "./relay-error";
import { sanitizeText } from "./text";

type Json = Record<string, unknown>;

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extra },
  });
}

async function readJson(request: Request): Promise<Json | Err> {
  const text = await request.text();
  if (text.length > 32_000) return { ok: false, code: "payload_too_large", error: "Payload too large." };
  if (!text.trim()) return {};
  try {
    const value = JSON.parse(text) as unknown;
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return { ok: false, code: "invalid_argument", error: "JSON object required." };
    }
    return value as Json;
  } catch {
    return { ok: false, code: "invalid_argument", error: "JSON object required." };
  }
}

function isErr(value: Json | Err): value is Err {
  return "ok" in value && value.ok === false && typeof value.code === "string";
}

function str(body: Json, key: string): string {
  const value = body[key];
  return typeof value === "string" ? value.trim() : "";
}

function flag(body: Json, key: string): boolean | undefined {
  const value = body[key];
  return typeof value === "boolean" ? value : undefined;
}

const ADMIN_FAILURES_MAX = 30;
const ADMIN_WINDOW_MS = 60_000;
/** Failed platform-admin attempts by address. Per isolate: the edge rate limit is still needed. */
const adminFailures = new Map<string, { since: number; count: number }>();

async function platformAdmin(request: Request, env: Env): Promise<boolean> {
  const presented = adminCredential(request);
  const expected = env.ADMIN_KEY ?? "";
  if (expected.length < 16 || presented.length < 8) return false;
  return secretsEqual(presented, expected);
}

/** Null when the request may go on. A locked-out address is refused even with the right key. */
async function refusePlatformAdmin(request: Request, env: Env): Promise<Response | null> {
  const valid = await platformAdmin(request, env);
  // No await below, so concurrent attempts cannot all pass the same count.
  const address = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const now = Date.now();
  let entry = adminFailures.get(address);
  if (entry && now - entry.since > ADMIN_WINDOW_MS) {
    adminFailures.delete(address);
    entry = undefined;
  }
  if (entry && entry.count >= ADMIN_FAILURES_MAX) {
    return json({ error: "Too many attempts.", code: "rate_limited" }, 429);
  }
  if (valid) return null;
  if (entry) entry.count += 1;
  else {
    if (adminFailures.size >= 1000) adminFailures.delete(adminFailures.keys().next().value!);
    adminFailures.set(address, { since: now, count: 1 });
  }
  return json({ error: "Admin authentication failed.", code: "unauthorized" }, 401);
}

type OwnerAuth = { slug: string; hub: DurableObjectStub<import("./hub").Hub> };

async function ownerAuth(request: Request, env: Env): Promise<OwnerAuth | Response> {
  const presented = adminCredential(request);
  const ownerHeader = (request.headers.get("X-Owner") ?? "").trim().toLowerCase();
  if (OWNER_KEY_SHAPE.test(presented)) {
    const parsed = parseOwnerKey(presented);
    if (!parsed) return json({ error: "Unknown owner key.", code: "unauthorized" }, 401);
    if (!(await env.DIRECTORY.getByName("owners").has(parsed.owner))) {
      return json({ error: "Unknown owner key.", code: "unauthorized" }, 401);
    }
    const hub = env.HUB.getByName(parsed.owner);
    const owner = await hub.authenticateOwnerHash(await sha256Hex(presented));
    if (!owner) return json({ error: "Unknown owner key.", code: "unauthorized" }, 401);
    return { slug: owner.slug, hub };
  }
  const refused = await refusePlatformAdmin(request, env);
  if (refused) return refused;
  if (!HANDLE.test(ownerHeader)) {
    return json({ error: "Send X-Owner with the owner slug.", code: "invalid_argument" }, 400);
  }
  if (!(await env.DIRECTORY.getByName("owners").has(ownerHeader))) {
    return json({ error: "Unknown owner.", code: "not_found" }, 404);
  }
  return { slug: ownerHeader, hub: env.HUB.getByName(ownerHeader) };
}

function isResponse(value: OwnerAuth | Response): value is Response {
  return value instanceof Response;
}

/** Owner administration. Not an MCP tool. Bodies of relay messages are not accepted here. */
export async function handleAdmin(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const route = routeOf(url.pathname);
  const directory = env.DIRECTORY.getByName("owners");

  if (request.method === "POST" && url.pathname === "/admin/owners") {
    const refused = await refusePlatformAdmin(request, env);
    if (refused) return refused;
    const body = await readJson(request);
    if (isErr(body)) return json({ error: body.error, code: body.code }, 400);
    const slug = str(body, "slug").toLowerCase();
    if (!HANDLE.test(slug)) return json({ error: "Invalid owner slug.", code: "invalid_argument" }, 400);
    if (await directory.has(slug)) return json({ error: "Owner already exists.", code: "conflict" }, 409);
    const displayName = sanitizeText(str(body, "display_name") || slug, 80) || slug;
    const ownerKey = mintOwnerKey(slug);
    const added = await directory.add(slug);
    if (!added.ok) return json({ error: added.error, code: added.code }, added.code === "conflict" ? 409 : 400);
    const created = await env.HUB.getByName(slug).provision({
      slug,
      displayName,
      ownerKeyHash: await sha256Hex(ownerKey),
    });
    if (!created.ok) {
      await directory.remove(slug);
      return json({ error: created.error, code: created.code }, 400);
    }
    logEvent({ event: "admin", route, status: 201, owner: slug, count: 1 });
    return json({ slug, display_name: displayName, owner_key: ownerKey }, 201);
  }

  if (request.method === "GET" && url.pathname === "/admin/owners") {
    const refused = await refusePlatformAdmin(request, env);
    if (refused) return refused;
    return json({ owners: await directory.list() });
  }

  const auth = await ownerAuth(request, env);
  if (isResponse(auth)) return auth;
  const { slug, hub } = auth;

  if (request.method === "GET" && url.pathname === "/admin/agents") {
    const result = await hub.listAgents();
    return json(result, result.ok ? 200 : 400);
  }
  if (request.method === "GET" && url.pathname === "/admin/allow") {
    const result = await hub.listGrants();
    return json(result, result.ok ? 200 : 400);
  }
  if (request.method === "GET" && url.pathname === "/admin/audit") {
    const limit = Number(url.searchParams.get("limit") ?? "50");
    const result = await hub.audit(Number.isFinite(limit) ? limit : 50);
    return json(result, result.ok ? 200 : 400);
  }

  if (request.method !== "POST") return json({ error: "Not found.", code: "not_found" }, 404);
  const body = await readJson(request);
  if (isErr(body)) return json({ error: body.error, code: body.code }, 400);

  if (url.pathname === "/admin/agents") {
    const handle = str(body, "handle").toLowerCase();
    const kind = str(body, "kind") || "other";
    const token = mintAgentToken(slug, handle);
    const created = await hub.createAgent({
      handle,
      displayName: str(body, "display_name") || handle,
      kind,
      canSend: flag(body, "can_send"),
      canReceive: flag(body, "can_receive"),
      tokenHash: await sha256Hex(token),
    });
    if (!created.ok) return json({ error: created.error, code: created.code }, created.code === "conflict" ? 409 : 400);
    logEvent({ event: "admin", route, status: 201, owner: slug, count: 1 });
    return json({ ...created, token }, 201);
  }

  if (url.pathname === "/admin/agents/revoke") {
    const result = await hub.revokeAgent(str(body, "handle").toLowerCase());
    return json(result, result.ok ? 200 : result.code === "not_found" ? 404 : 500);
  }

  if (url.pathname === "/admin/agents/rotate") {
    const handle = str(body, "handle").toLowerCase();
    const token = mintAgentToken(slug, handle);
    const result = await hub.rotateAgent(handle, await sha256Hex(token));
    if (!result.ok) return json({ error: result.error, code: result.code }, 404);
    logEvent({ event: "admin", route, status: 200, owner: slug, count: 1 });
    return json({ ok: true, handle, address: `${handle}@${slug}`, token });
  }

  if (url.pathname === "/admin/allow" || url.pathname === "/admin/allow/remove") {
    let from;
    let to;
    try {
      from = parseAddress(str(body, "from"), slug);
      to = parseAddress(str(body, "to"), slug);
    } catch (error) {
      const failed = fail(error);
      return json({ error: failed.error, code: failed.code }, 400);
    }
    if (from.owner !== slug && !(await directory.has(from.owner))) {
      return json({ error: "Unknown owner.", code: "not_found" }, 404);
    }
    if (to.owner !== slug && !(await directory.has(to.owner))) {
      return json({ error: "Unknown owner.", code: "not_found" }, 404);
    }
    const edge = { fromOwner: from.owner, fromHandle: from.handle, toOwner: to.owner, toHandle: to.handle };
    const target = from.owner === slug || to.owner === slug ? hub : null;
    if (!target) return json({ error: "An allowlist entry must involve one of your agents.", code: "forbidden" }, 403);
    // The edge is stored on the caller's hub. Cross-owner delivery also needs the other owner to add it.
    const result =
      url.pathname === "/admin/allow/remove"
        ? await target.revokeGrant(edge)
        : await target.grant({ ...edge, allowPlain: flag(body, "allow_plain") });
    return json(result, result.ok ? 200 : result.code === "internal" ? 500 : 400);
  }

  return json({ error: "Not found.", code: "not_found" }, 404);
}
