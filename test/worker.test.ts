import { env } from "cloudflare:workers";
import { createExecutionContext, runInDurableObject, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";

import { sha256Hex } from "../src/crypto";
import worker from "../src/index";

const IncomingRequest = Request<unknown, IncomingRequestCfProperties>;

async function call(path: string, init: RequestInit<IncomingRequestCfProperties> = {}): Promise<Response> {
  const ctx = createExecutionContext();
  const response = await worker.fetch(new IncomingRequest(`http://localhost:8787${path}`, init), env, ctx);
  await waitOnExecutionContext(ctx);
  return response;
}

async function post(path: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return call(path, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

describe("worker auth", () => {
  it("mints a token once, stores only its hash, and rejects the hash as a credential", async () => {
    const denied = await post("/admin/owners", { slug: "nope" });
    expect(denied.status).toBe(401);

    const slug = `w${crypto.randomUUID().replace(/-/g, "").slice(0, 8)}`;
    const created = await post(
      "/admin/owners",
      { slug, display_name: "Worker test" },
      { Authorization: `Bearer ${env.ADMIN_KEY}` },
    );
    expect(created.status).toBe(201);
    const owner = (await created.json()) as { owner_key: string; slug: string };
    expect(owner.owner_key.startsWith(`own_${slug}.`)).toBe(true);

    const agent = await post(
      "/admin/agents",
      { handle: "alpha", kind: "grok-bot" },
      { Authorization: `Bearer ${owner.owner_key}` },
    );
    expect(agent.status).toBe(201);
    const minted = (await agent.json()) as { token: string; handle: string };
    const hash = await sha256Hex(minted.token);

    const hub = env.HUB.getByName(slug);
    const stored = await runInDurableObject(hub, async (_instance, state) =>
      JSON.stringify(state.storage.sql.exec("SELECT token_hash FROM agents").toArray()),
    );
    expect(stored).toContain(hash);
    expect(stored).not.toContain(minted.token);

    const missing = await call("/mcp", { method: "POST", body: "{}" });
    expect(missing.status).toBe(401);
    const hashAsToken = await call("/mcp", {
      method: "POST",
      headers: { Authorization: `Bearer ${hash}` },
      body: "{}",
    });
    expect(hashAsToken.status).toBe(401);

    const authed = await call("/mcp", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${minted.token}`,
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "worker-test", version: "0" },
        },
      }),
    });
    expect(authed.status).not.toBe(401);
    const card = await call("/");
    expect(card.status).toBe(200);
    const guide = await call("/llms.txt");
    expect(await guide.text()).toContain("whoami");
  });
});

describe("admin throttle", () => {
  it("locks out an address after repeated failures, even with the right key, and no other address", async () => {
    const attempt = (ip: string, key: string) =>
      call("/admin/owners", { headers: { Authorization: `Bearer ${key}`, "CF-Connecting-IP": ip } });
    for (let i = 0; i < 30; i++) {
      expect((await attempt("203.0.113.7", "wrong-admin-key")).status).toBe(401);
    }
    expect((await attempt("203.0.113.7", "wrong-admin-key")).status).toBe(429);
    expect((await attempt("203.0.113.7", env.ADMIN_KEY!)).status).toBe(429);
    expect((await attempt("203.0.113.8", env.ADMIN_KEY!)).status).toBe(200);
  });
});
