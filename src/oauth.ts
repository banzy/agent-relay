/**
 * OAuth sign-in, for clients that cannot send a relay token themselves (claude.ai, ChatGPT).
 *
 * It is on only when an `OAUTH_KV` namespace is bound. On the approval page the owner pastes the
 * token of the one agent the client may act as. The grant keeps that token's hash, encrypted, so
 * revoking or rotating the agent ends the connection on its next request.
 */
import {
  AuthorizationError,
  CimdFetchError,
  OAuthError,
  OAuthProvider,
  insufficientScope,
  type ConsentDescription,
  type OAuthHelpers,
  type OAuthResourceContext,
} from "@cloudflare/workers-oauth-provider";

import { parseAgentToken } from "./bearer";
import { sha256Hex } from "./crypto";
import type { Hub } from "./hub";
import { logEvent } from "./log";

export interface GrantProps {
  owner: string;
  handle: string;
  tokenHash: string;
}

/** Both are needed for any use: receiving a message deletes it, so there is no read-only mode. */
const SCOPES = ["read", "write"];

/** A grant ends after this long without the client refreshing it. */
const GRANT_IDLE_SECONDS = 30 * 24 * 60 * 60;

/**
 * Where access may be sent. Anyone can register a client, so without this list a stranger's app
 * could ask the owner to paste a token into an approval page that really is on this relay.
 */
const REDIRECT_HOSTS = new Set(["claude.ai", "claude.com", "chatgpt.com"]);
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export const OAUTH_PATHS = new Set(["/authorize", "/oauth/token", "/oauth/register"]);

export function allowedRedirect(uri: string): boolean {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return false;
  }
  if (LOOPBACK.has(url.hostname)) return url.protocol === "http:" || url.protocol === "https:";
  return url.protocol === "https:" && REDIRECT_HOSTS.has(url.hostname);
}

/**
 * Needs the KV namespace and a public address that matches how the Worker is reached. A deploy that
 * kept the localhost default would otherwise send clients to their own machine.
 */
export function oauthConfigured(env: Env, requestUrl: URL): boolean {
  if (!env.OAUTH_KV) return false;
  try {
    const publicUrl = new URL(env.MCP_PUBLIC_URL);
    if (LOOPBACK.has(publicUrl.hostname)) return LOOPBACK.has(requestUrl.hostname);
    return publicUrl.protocol === "https:";
  } catch {
    return false;
  }
}

/** The agent's hub, or null once the token behind the grant was revoked or rotated. */
async function hubFor(env: Env, props: GrantProps | undefined): Promise<DurableObjectStub<Hub> | null> {
  if (!props?.owner || !props.tokenHash) return null;
  const hub = env.HUB.getByName(props.owner);
  return (await hub.authenticateAgentHash(props.tokenHash)) ? hub : null;
}

/** A revoked or rotated agent cannot refresh. `invalid_grant` also deletes the grant. */
export async function checkGrantOnRefresh(env: Env, grantType: string, props: GrantProps | undefined): Promise<void> {
  if (grantType !== "refresh_token") return;
  if (!(await hubFor(env, props))) {
    throw new OAuthError("invalid_grant", { description: "That agent token no longer works." });
  }
}

type ServeMcp = (
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  hub: DurableObjectStub<Hub>,
  tokenHash: string,
) => Promise<Response>;

export function oauthProvider(env: Env, serve: ServeMcp): OAuthProvider<Env> {
  const base = new URL(env.MCP_PUBLIC_URL).origin;
  return new OAuthProvider<Env>({
    apiRoute: "/mcp",
    apiHandler: {
      async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
        const { props, auth } = ctx as OAuthResourceContext<GrantProps>;
        if (!SCOPES.every((scope) => auth.scope.includes(scope))) return insufficientScope(auth, SCOPES);
        const hub = await hubFor(env, props);
        if (!hub) {
          return new Response(JSON.stringify({ error: "Sign in again.", code: "unauthorized" }), {
            status: 401,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "WWW-Authenticate": `Bearer error="invalid_token", resource_metadata="${base}/.well-known/oauth-protected-resource/mcp"`,
            },
          });
        }
        return serve(request, env, ctx, hub, props.tokenHash);
      },
    },
    defaultHandler: {
      fetch: (request: Request, env: Env) => authorize(request, env),
    },
    authorizeEndpoint: "/authorize",
    tokenEndpoint: "/oauth/token",
    clientRegistrationEndpoint: "/oauth/register",
    clientIdMetadataDocumentEnabled: true,
    scopesSupported: [...SCOPES, "offline_access"],
    resourceMetadata: { resource: `${base}/mcp`, authorization_servers: [base], resource_name: "Bot Relay" },
    requiredScopes: SCOPES,
    refreshTokenTTL: GRANT_IDLE_SECONDS,
    refreshTokenIdleTTL: GRANT_IDLE_SECONDS,
    clientRegistrationCallback: ({ clientMetadata }) => {
      const uris = clientMetadata.redirect_uris;
      if (Array.isArray(uris) && uris.length > 0 && uris.every((uri) => typeof uri === "string" && allowedRedirect(uri))) {
        return;
      }
      return { code: "invalid_redirect_uri", description: "This relay does not accept that redirect address." };
    },
    tokenExchangeCallback: async ({ grantType, props, env }) => {
      await checkGrantOnRefresh(env, grantType, props as GrantProps | undefined);
    },
    // The library's default writes the description to the console. Only the code and status are logged.
    onError: ({ code, status }) => {
      logEvent({ event: "oauth_error", code, status });
    },
  });
}

async function agentFromToken(env: Env, token: string): Promise<GrantProps | null> {
  const parsed = parseAgentToken(token);
  if (!parsed) return null;
  if (!(await env.DIRECTORY.getByName("owners").has(parsed.owner))) return null;
  const tokenHash = await sha256Hex(token);
  const agent = await env.HUB.getByName(parsed.owner).authenticateAgentHash(tokenHash);
  return agent ? { owner: parsed.owner, handle: agent.handle, tokenHash } : null;
}

const NOT_ALLOWED = "This app is not allowed to connect to this relay.";

/** `/authorize`: shows the approval page, then accepts or declines it. */
async function authorize(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== "/authorize") return messagePage("Not found.", 404);
  if (request.method !== "GET" && request.method !== "POST") return messagePage("Method not allowed.", 405);
  const oauth = env.OAUTH_PROVIDER as OAuthHelpers;
  try {
    if (request.method === "GET") {
      const auth = await oauth.parseAuthRequest(request);
      if (!allowedRedirect(auth.redirectUri)) return messagePage(NOT_ALLOWED, 403);
      const details = await oauth.describeConsent(auth);
      const consent = await oauth.beginConsent(auth);
      return htmlResponse(consentHtml(details, consent.handle, url.search), 200, consent.headers);
    }

    const form = await request.formData().catch(() => null);
    if (!form) return messagePage("That request was not a form.", 400);
    const handle = String(form.get("handle") ?? "");
    if (form.get("decision") !== "approve") {
      const denied = await oauth.denyConsent(request, handle);
      return new Response(null, { status: 302, headers: denied.headers });
    }

    // Checked before the one-time handle is used up, so a mistyped token can be tried again.
    const props = await agentFromToken(env, String(form.get("agent_token") ?? "").trim());
    if (!props) {
      const auth = await oauth.parseAuthRequest(new Request(request.url));
      if (!allowedRedirect(auth.redirectUri)) return messagePage(NOT_ALLOWED, 403);
      const details = await oauth.describeConsent(auth);
      const error = "That is not a working agent token. Check it and try again.";
      return htmlResponse(consentHtml(details, handle, url.search, error), 400);
    }

    const approved = await oauth.approveConsent(request, handle);
    if (!allowedRedirect(approved.request.redirectUri)) return messagePage(NOT_ALLOWED, 403);
    const { redirectTo } = await oauth.completeAuthorization({
      request: approved.request,
      userId: `${props.owner}.${props.handle}`,
      metadata: {},
      scope: approved.request.scope.includes("offline_access") ? [...SCOPES, "offline_access"] : SCOPES,
      props,
    });
    approved.headers.set("Location", redirectTo);
    logEvent({ event: "oauth_grant", route: "/authorize", status: 302, owner: props.owner });
    return new Response(null, { status: 302, headers: approved.headers });
  } catch (error) {
    if (error instanceof AuthorizationError) {
      if (error.redirectTo && error.redirectUri && allowedRedirect(error.redirectUri)) {
        return Response.redirect(error.redirectTo, 302);
      }
      return messagePage(`${error.description}. Start the connection again from your app.`, 400);
    }
    if (error instanceof CimdFetchError) return messagePage("This app could not be verified.", 400);
    throw error;
  }
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => `&#${char.charCodeAt(0)};`);
}

function htmlResponse(body: string, status: number, extra?: Headers): Response {
  const headers = new Headers(extra);
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  // No form-action rule: browsers apply it to the redirect back to the client as well.
  headers.set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "same-origin");
  headers.set("X-Content-Type-Options", "nosniff");
  return new Response(body, { status, headers });
}

function layout(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 30rem; margin: 3rem auto; padding: 0 1.25rem; color: #1c1c1e; background: #fff; }
  h1 { font-size: 1.35rem; line-height: 1.3; }
  strong { overflow-wrap: anywhere; }
  label { display: block; font-weight: 600; margin: 1.25rem 0 .35rem; }
  input[type=password] { box-sizing: border-box; width: 100%; font: inherit; padding: .55rem; border: 1px solid #8e8e93; border-radius: .4rem; }
  button { font: inherit; padding: .55rem 1.1rem; margin: 1rem .5rem 0 0; border: 1px solid #8e8e93; border-radius: .4rem; background: #fff; color: inherit; }
  button.primary { background: #1c1c1e; border-color: #1c1c1e; color: #fff; }
  .error { color: #b3261e; font-weight: 600; }
  .note { color: #55555a; font-size: .9rem; }
  @media (prefers-color-scheme: dark) {
    body { color: #f2f2f7; background: #1c1c1e; }
    button { background: #2c2c2e; }
    button.primary { background: #f2f2f7; border-color: #f2f2f7; color: #1c1c1e; }
    .error { color: #ffb4ab; }
    .note { color: #aeaeb2; }
  }
</style>
${body}
</html>`;
}

function messagePage(message: string, status: number): Response {
  return htmlResponse(layout("Bot Relay", `<h1>Bot Relay</h1><p>${escapeHtml(message)}</p>`), status);
}

/** Every value from `details` comes from the client, so all of it is escaped. */
function consentHtml(details: ConsentDescription, handle: string, search: string, error = ""): string {
  const name = escapeHtml(details.clientName);
  const origin = details.clientDomain
    ? `Published by <strong>${escapeHtml(details.clientDomain)}</strong>.`
    : "The app chose this name itself; it is not verified.";
  return layout(
    "Connect to Bot Relay",
    `<h1>Allow ${name} to use your relay?</h1>
<p>${origin} Access will be sent to <strong>${escapeHtml(details.redirectHost)}</strong>.</p>
${details.redirectIsLoopback ? "<p><strong>This sends access to a program on your computer.</strong> Continue only if you just started connecting from it.</p>" : ""}
<p>It will be able to read, send and receive messages as the agent whose token you enter, and edit that agent's profile.</p>
${error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : ""}
<form method="post" action="/authorize${escapeHtml(search)}">
  <input type="hidden" name="handle" value="${escapeHtml(handle)}">
  <label for="agent_token">Agent token</label>
  <input type="password" id="agent_token" name="agent_token" autocomplete="off" spellcheck="false" placeholder="rly_…">
  <p class="note">Use a token made for this app. Revoking or rotating it disconnects the app.</p>
  <button class="primary" name="decision" value="approve">Allow</button>
  <button name="decision" value="deny">Deny</button>
</form>`,
  );
}
