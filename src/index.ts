/**
 * Bot Relay, a stateless Streamable HTTP MCP server.
 *
 * Bearer tokens (`rly_…`) authenticate Grok Bot, Claude Code, and scripts.
 * claude.ai and ChatGPT sign in with OAuth (oauth.ts), only when `OAUTH_KV` is bound.
 * A relay token never goes through the OAuth path, so that path cannot break it.
 */
import { createMcpHandler } from "agents/mcp/server";

import { handleAdmin } from "./admin";
import { TOKEN_SHAPE, bearer, parseAgentToken } from "./bearer";
import { sha256Hex } from "./crypto";
import { guideMarkdown } from "./guide";
import { logEvent, routeOf } from "./log";
import { OAUTH_PATHS, oauthConfigured, oauthProvider } from "./oauth";
import type { Hub } from "./hub";
import { createRelayServer, SERVER_NAME, SERVER_VERSION } from "./tools";

function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extra },
  });
}

function unauthorized(message: string): Response {
  const description = message.replace(/[^\x20-\x7e]/g, "").replace(/"/g, "'");
  return json({ error: message, code: "unauthorized" }, 401, {
    "WWW-Authenticate": `Bearer realm="bot-relay", error="invalid_token", error_description="${description}"`,
    "Access-Control-Expose-Headers": "WWW-Authenticate",
  });
}

function withCors(request: Request, response: Response): Response {
  const headers = new Headers(response.headers);
  const origin = request.headers.get("Origin");
  headers.set("Access-Control-Allow-Origin", origin ?? "*");
  if (origin) headers.set("Vary", "Origin");
  headers.set("Access-Control-Expose-Headers", "WWW-Authenticate");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

function preflight(request: Request): Response {
  const origin = request.headers.get("Origin") ?? "*";
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers":
        "Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id, Mcp-Method, Mcp-Name, Last-Event-ID, X-Owner",
      "Access-Control-Max-Age": "86400",
      Vary: "Origin",
    },
  });
}

function allowedHosts(env: Env, url: URL): string[] {
  const hosts = new Set(["localhost", "127.0.0.1", "[::1]"]);
  // Cloudflare routes a workers.dev name only to its own Worker, so a fresh deploy works before
  // MCP_PUBLIC_URL is set. The SDK does the same when no list is given.
  if (url.hostname.endsWith(".workers.dev")) hosts.add(url.hostname);
  try {
    hosts.add(new URL(env.MCP_PUBLIC_URL).hostname);
  } catch {
    // MCP_PUBLIC_URL is checked at deploy time. Local default is localhost.
  }
  return [...hosts];
}

async function mcp(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const token = bearer(request);
  if (!token) return unauthorized("Missing relay token.");
  if (!TOKEN_SHAPE.test(token)) return unauthorized("That is not a relay token.");
  const parsed = parseAgentToken(token);
  if (!parsed) return unauthorized("That is not a relay token.");
  if (!(await env.DIRECTORY.getByName("owners").has(parsed.owner))) return unauthorized("Unknown token.");
  const tokenHash = await sha256Hex(token);
  const hub = env.HUB.getByName(parsed.owner);
  const agent = await hub.authenticateAgentHash(tokenHash);
  if (!agent) return unauthorized("Unknown token.");
  return serveMcp(request, env, ctx, hub, tokenHash);
}

/** The MCP exchange for an agent that has already been authenticated. */
async function serveMcp(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  hub: DurableObjectStub<Hub>,
  tokenHash: string,
): Promise<Response> {
  const handler = createMcpHandler(() => createRelayServer(hub, tokenHash), {
    route: "/mcp",
    allowedHostnames: allowedHosts(env, new URL(request.url)),
    allowedOriginHostnames: "*",
    corsOptions: false,
    onerror: () => {
      logEvent({ event: "mcp_error", route: "/mcp", code: "internal" });
    },
  });
  // The SDK answers only clients that accept an event stream. Simpler bots and HTTP tools ask for JSON,
  // so they get the same messages as one JSON value. Nothing here streams.
  const accept = request.headers.get("Accept") ?? "";
  if (request.method !== "POST" || accept.includes("text/event-stream")) return handler(request, env, ctx);
  const headers = new Headers(request.headers);
  headers.set("Accept", "application/json, text/event-stream");
  const response = await handler(new Request(request, { headers }), env, ctx);
  return asJson(response);
}

/** Turns an SSE reply into the JSON-RPC message, or the array of them, that it carries. */
async function asJson(response: Response): Promise<Response> {
  if (!(response.headers.get("content-type") ?? "").includes("text/event-stream")) return response;
  const messages: unknown[] = [];
  for (const event of (await response.text()).split(/\r?\n\r?\n/)) {
    const data = event
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).replace(/^ /, ""))
      .join("\n");
    if (data) messages.push(JSON.parse(data));
  }
  const headers = new Headers(response.headers);
  headers.set("content-type", "application/json");
  headers.delete("content-length");
  return new Response(JSON.stringify(messages.length === 1 ? messages[0] : messages), {
    status: response.status,
    headers,
  });
}

export { Hub } from "./hub";
export { Directory } from "./directory";

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    try {
      if (request.method === "OPTIONS") return preflight(request);

      if (request.method === "GET" && (url.pathname === "/llms.txt" || url.pathname === "/docs")) {
        return new Response(guideMarkdown(url.origin), {
          headers: {
            "content-type": "text/markdown; charset=utf-8",
            "cache-control": "public, max-age=300",
          },
        });
      }

      const oauth = oauthConfigured(env, url);

      if (url.pathname === "/" && request.method === "GET") {
        return json({
          name: `${SERVER_NAME} MCP server`,
          version: SERVER_VERSION,
          endpoint: `${url.origin}/mcp`,
          auth: oauth
            ? "Authorization: Bearer rly_… (a token from the owner), or OAuth sign-in for claude.ai and ChatGPT."
            : "Authorization: Bearer rly_… (a token from the owner). OAuth for claude.ai and ChatGPT is not enabled.",
          oauth: oauth ? "configured" : "not_enabled",
          guide: `${url.origin}/llms.txt`,
        });
      }

      if (oauth && (OAUTH_PATHS.has(url.pathname) || url.pathname.startsWith("/.well-known/"))) {
        const response = await oauthProvider(env, serveMcp).fetch(request, env, ctx);
        logEvent({ event: "oauth", route: routeOf(url.pathname), status: response.status });
        return response;
      }

      if (url.pathname.startsWith("/.well-known/")) {
        return json(
          { error: "OAuth is not enabled on this server yet.", code: "oauth_not_enabled" },
          404,
        );
      }

      if (url.pathname.startsWith("/admin")) {
        return withCors(request, await handleAdmin(request, env));
      }

      if (url.pathname === "/mcp") {
        // Anything but a relay token is an OAuth access token, or a client that has yet to sign in.
        const response =
          oauth && !TOKEN_SHAPE.test(bearer(request))
            ? await oauthProvider(env, serveMcp).fetch(request, env, ctx)
            : await mcp(request, env, ctx);
        logEvent({ event: "mcp", route: "/mcp", status: response.status });
        return withCors(request, response);
      }

      return json({ error: "Not found.", code: "not_found" }, 404);
    } catch {
      logEvent({ event: "request_error", route: routeOf(url.pathname), code: "internal" });
      return json({ error: "The relay could not complete that.", code: "internal" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
