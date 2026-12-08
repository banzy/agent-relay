/** The whole sign-in as a connector does it: discover, register, approve, exchange, call. */
import { env } from "cloudflare:workers";
import { createExecutionContext, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import worker from "../src/index";
import { allowedRedirect } from "../src/oauth";

const ORIGIN = "http://localhost:8787";
const CALLBACK = "https://claude.ai/api/mcp/auth_callback";
const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

// The other test files run without OAUTH_KV, which is how the relay runs until the owner adds it.
const oauthEnv = () => ({ ...env, OAUTH_KV: (env as unknown as { TEST_OAUTH_KV: KVNamespace }).TEST_OAUTH_KV });

async function call(url: string, init: RequestInit<IncomingRequestCfProperties> = {}, bindings: Env = oauthEnv()) {
  const target = new URL(url, ORIGIN);
  const headers = new Headers(init.headers);
  headers.set("host", target.host);
  const ctx = createExecutionContext();
  const response = await worker.fetch(new IncomingRequest(target, { ...init, headers, redirect: "manual" }), bindings, ctx);
  await waitOnExecutionContext(ctx);
  return response;
}

async function admin(path: string, key: string, body: unknown) {
  const response = await call(path, {
    method: "POST",
    headers: { Authorization: `Bearer ${key}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return (await response.json()) as Record<string, string>;
}

async function setup() {
  const slug = `o${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`;
  const owner = await admin("/admin/owners", env.ADMIN_KEY!, { slug });
  const agent = await admin("/admin/agents", owner.owner_key!, { handle: "chat", kind: "claude" });
  return { slug, ownerKey: owner.owner_key!, token: agent.token! };
}

function form(fields: Record<string, string>, headers: Record<string, string> = {}) {
  return {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(fields).toString(),
  };
}

function register(redirect: string, name = "Claude") {
  return call("/oauth/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_name: name, redirect_uris: [redirect], token_endpoint_auth_method: "none" }),
  });
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

/** Registers a client and opens the approval page. */
async function openConsent(name = "Claude") {
  const registered = await register(CALLBACK, name);
  expect(registered.status).toBe(201);
  const clientId = ((await registered.json()) as { client_id: string }).client_id;
  const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: CALLBACK,
    state: "state-123",
    scope: "read write",
    code_challenge: base64url(new Uint8Array(digest)),
    code_challenge_method: "S256",
    resource: `${ORIGIN}/mcp`,
  });
  const path = `/authorize?${query}`;
  const page = await call(path);
  expect(page.status).toBe(200);
  const html = await page.text();
  const handle = /name="handle" value="([^"]+)"/.exec(html)?.[1] ?? "";
  const cookie = (page.headers.get("set-cookie") ?? "").split(";")[0]!;
  return { clientId, verifier, path, page, html, handle, cookie };
}

async function connect(token: string) {
  const consent = await openConsent();
  const approved = await call(
    consent.path,
    form({ handle: consent.handle, agent_token: token, decision: "approve" }, { Cookie: consent.cookie }),
  );
  expect(approved.status).toBe(302);
  const back = new URL(approved.headers.get("location")!);
  expect(`${back.origin}${back.pathname}`).toBe(CALLBACK);
  expect(back.searchParams.get("state")).toBe("state-123");
  const exchanged = await call(
    "/oauth/token",
    form({
      grant_type: "authorization_code",
      code: back.searchParams.get("code")!,
      redirect_uri: CALLBACK,
      client_id: consent.clientId,
      code_verifier: consent.verifier,
    }),
  );
  expect(exchanged.status).toBe(200);
  const tokens = (await exchanged.json()) as { access_token: string; refresh_token: string; scope: string };
  return { ...tokens, clientId: consent.clientId };
}

function tool(accessToken: string, name = "whoami") {
  return call("/mcp", {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }),
  });
}

function refresh(grant: { refresh_token: string; clientId: string }) {
  return call(
    "/oauth/token",
    form({ grant_type: "refresh_token", refresh_token: grant.refresh_token, client_id: grant.clientId }),
  );
}

describe("oauth sign-in", () => {
  it("publishes where to sign in", async () => {
    const challenge = await call("/mcp", { method: "POST", body: "{}" });
    expect(challenge.status).toBe(401);
    expect(challenge.headers.get("WWW-Authenticate")).toContain(
      `resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`,
    );

    const resource = await call("/.well-known/oauth-protected-resource/mcp");
    expect(await resource.json()).toMatchObject({ resource: `${ORIGIN}/mcp`, authorization_servers: [ORIGIN] });
    const server = await call("/.well-known/oauth-authorization-server");
    expect(await server.json()).toMatchObject({
      authorization_endpoint: `${ORIGIN}/authorize`,
      token_endpoint: `${ORIGIN}/oauth/token`,
      registration_endpoint: `${ORIGIN}/oauth/register`,
      code_challenge_methods_supported: ["S256"],
    });
    const card = await call("/");
    expect(await card.json()).toMatchObject({ oauth: "configured" });
  });

  it("lets an approved client act as the chosen agent, and refresh", async () => {
    const { slug, token } = await setup();
    const grant = await connect(token);
    expect(grant.scope.split(" ")).toEqual(expect.arrayContaining(["read", "write"]));

    const answered = await tool(grant.access_token);
    expect(answered.status).toBe(200);
    expect(await answered.text()).toContain(`chat@${slug}`);

    const refreshed = await refresh(grant);
    expect(refreshed.status).toBe(200);
    const next = (await refreshed.json()) as { access_token: string };
    expect((await tool(next.access_token)).status).toBe(200);

    // A relay token still works the way it did, with OAuth on.
    expect((await tool(token)).status).toBe(200);
  });

  it("disconnects when the agent is revoked", async () => {
    const { ownerKey, token } = await setup();
    const grant = await connect(token);
    await admin("/admin/agents/revoke", ownerKey, { handle: "chat" });

    const refused = await tool(grant.access_token);
    expect(refused.status).toBe(401);
    expect(refused.headers.get("WWW-Authenticate")).toContain("invalid_token");
    const refreshed = await refresh(grant);
    expect(refreshed.status).toBe(400);
    expect(await refreshed.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("disconnects when the agent token is rotated", async () => {
    const { ownerKey, token } = await setup();
    const grant = await connect(token);
    await admin("/admin/agents/rotate", ownerKey, { handle: "chat" });
    expect((await tool(grant.access_token)).status).toBe(401);
    expect((await refresh(grant)).status).toBe(400);
  });

  it("gives no code for a wrong token, and lets the owner try again", async () => {
    const { token } = await setup();
    const consent = await openConsent();
    const wrong = `${token.slice(0, -1)}${token.endsWith("A") ? "B" : "A"}`;
    const submit = (agentToken: string) =>
      call(
        consent.path,
        form({ handle: consent.handle, agent_token: agentToken, decision: "approve" }, { Cookie: consent.cookie }),
      );

    const refused = await submit(wrong);
    expect(refused.status).toBe(400);
    expect(refused.headers.get("location")).toBeNull();
    const html = await refused.text();
    expect(html).toContain("not a working agent token");
    expect(html).not.toContain(wrong);
    expect((await submit(token)).status).toBe(302);
    // The page works once.
    expect((await submit(token)).status).toBe(400);
  });

  it("answers a post that is not a form without failing", async () => {
    const consent = await openConsent();
    const odd = await call(consent.path, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
    expect(odd.status).toBe(400);
  });

  it("needs the browser that opened the page", async () => {
    const { token } = await setup();
    const consent = await openConsent();
    const forged = await call(consent.path, form({ handle: consent.handle, agent_token: token, decision: "approve" }));
    expect(forged.status).toBe(400);
    expect(forged.headers.get("location")).toBeNull();
  });

  it("sends the refusal back to the client on Deny", async () => {
    const consent = await openConsent();
    const denied = await call(
      consent.path,
      form({ handle: consent.handle, decision: "deny" }, { Cookie: consent.cookie }),
    );
    expect(denied.status).toBe(302);
    const back = new URL(denied.headers.get("location")!);
    expect(back.searchParams.get("error")).toBe("access_denied");
    expect(back.searchParams.get("code")).toBeNull();
  });

  it("shows who is asking, escaped, on a page that cannot be framed", async () => {
    const consent = await openConsent('<img src=x onerror="alert(1)">');
    expect(consent.html).not.toContain("<img");
    expect(consent.html).toContain("claude.ai");
    expect(consent.page.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(consent.page.headers.get("cache-control")).toBe("no-store");
  });

  it("refuses to send access anywhere else", async () => {
    expect((await register("https://attacker.example/callback")).status).toBe(400);
    expect((await register("https://claude.ai.attacker.example/callback")).status).toBe(400);
    expect(allowedRedirect(CALLBACK)).toBe(true);
    expect(allowedRedirect("https://chatgpt.com/connector_platform_oauth_redirect")).toBe(true);
    expect(allowedRedirect("http://127.0.0.1:6274/oauth/callback")).toBe(true);
    expect(allowedRedirect("http://claude.ai/api/mcp/auth_callback")).toBe(false);
    expect(allowedRedirect("javascript:alert(1)")).toBe(false);
  });

  it("stays off without the namespace, or when the public address was left at localhost", async () => {
    const plain = await call("/.well-known/oauth-protected-resource/mcp", {}, env);
    expect(plain.status).toBe(404);

    const deployed = await call("https://relay.example.workers.dev/", {}, oauthEnv());
    expect(await deployed.json()).toMatchObject({ oauth: "not_enabled" });
  });
});
