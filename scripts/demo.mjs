// Two agents ping-pong through a local Bot Relay using the official MCP client.
//
//   npm run demo
//
// Starts `wrangler dev` unless RELAY_URL is already set. Creates one owner and
// two agents, delivers one stored message, then two live round trips.
// The stored body is deleted on delivery. Live messages are not stored.
import { spawn } from "node:child_process";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const port = process.env.PORT ?? "8787";
const adminKey = process.env.ADMIN_KEY ?? "demo-admin-key-not-for-prod";
const base = (process.env.RELAY_URL ?? `http://127.0.0.1:${port}`).replace(/\/$/, "");
const ownProcess = !process.env.RELAY_URL;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForReady(child) {
  let output = "";
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`wrangler did not become ready.\n${output}`)), 90_000);
    const onData = (chunk) => {
      output += chunk.toString();
      if (/Ready on|localhost:|127\.0\.0\.1:/.test(output) && /http/.test(output)) {
        clearTimeout(timer);
        resolve();
      }
    };
    child.stdout.on("data", onData);
    child.stderr.on("data", onData);
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`wrangler exited ${code} before it was ready.\n${output}`));
    });
  });
  await ready;
}

function startServer() {
  const child = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      port,
      "--inspector-port",
      "0",
      "--var",
      `ADMIN_KEY:${adminKey}`,
      "--var",
      `MCP_PUBLIC_URL:${base}`,
      "--ip",
      "127.0.0.1",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  return child;
}

async function api(path, body, auth) {
  const response = await fetch(`${base}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...(auth ? { authorization: `Bearer ${auth}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  const parsed = text ? JSON.parse(text) : {};
  if (!response.ok) throw new Error(`${path} -> ${response.status} ${text}`);
  return parsed;
}

async function connect(token, name) {
  const client = new Client({ name, version: "0.1.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${base}/mcp`), {
      authProvider: { token: async () => token },
    }),
  );
  return client;
}

async function call(client, tool, args = {}) {
  const result = await client.callTool({ name: tool, arguments: args });
  const text = result.content?.find((block) => block.type === "text")?.text ?? "";
  let data = result.structuredContent ?? null;
  if (!data && text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { text };
    }
  }
  return { error: Boolean(result.isError), data, text };
}

let failures = 0;
const check = (ok, label, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${label}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures += 1;
};

let child;
try {
  if (ownProcess) {
    child = startServer();
    await waitForReady(child);
    await sleep(300);
  }

  const slug = `demo${Date.now().toString(36)}`;
  const owner = await api("/admin/owners", { slug, display_name: "Demo" }, adminKey);
  const alpha = await api(
    "/admin/agents",
    { handle: "alpha", kind: "grok-bot", display_name: "Alpha" },
    owner.owner_key,
  );
  const beta = await api(
    "/admin/agents",
    { handle: "beta", kind: "claude", display_name: "Beta" },
    owner.owner_key,
  );
  await api("/admin/allow", { from: "alpha", to: "beta" }, owner.owner_key);
  await api("/admin/allow", { from: "beta", to: "alpha" }, owner.owner_key);
  console.log(`owner ${slug}`);
  console.log("tokens were minted and are used only by this process");

  const a = await connect(alpha.token, "relay-demo-alpha");
  const b = await connect(beta.token, "relay-demo-beta");

  const me = await call(a, "whoami");
  check(!me.error && me.data?.peers?.includes(`beta@${slug}`), "whoami lists the peer", me.error ? me.text : "");

  const queued = await call(a, "send_message", {
    to: "beta",
    body: "stored hello",
    persist: true,
    thread_id: "demo-box",
  });
  check(queued.data?.state === "queued", "mailbox accepts an offline message", queued.text);
  const taken = await call(b, "receive_messages", { wait_seconds: 0, max: 5 });
  check(
    taken.data?.messages?.[0]?.body === "stored hello" &&
      taken.data.messages[0].trust === "untrusted_peer_message" &&
      typeof taken.data.notice === "string",
    "mailbox delivery is marked untrusted and then deleted",
    taken.error ? taken.text : taken.data?.messages?.[0]?.trust,
  );
  const status = await call(a, "message_status", { message_id: queued.data?.message_id });
  check(status.data?.state === "delivered" && !JSON.stringify(status.data).includes("stored hello"), "status has no body", status.text);

  async function round(from, to, toHandle, body, thread) {
    const waiting = call(to, "receive_messages", { wait_seconds: 15, max: 1 });
    let sent;
    for (let attempt = 0; attempt < 20; attempt++) {
      sent = await call(from, "send_message", { to: toHandle, body, persist: false, thread_id: thread });
      if (!sent.error) break;
      if (sent.data?.code !== "recipient_not_listening") break;
      await sleep(200);
    }
    const got = await waiting;
    return { sent, got };
  }

  const ping = await round(a, b, "beta", "ping 1", "demo-live");
  check(ping.sent?.data?.state === "delivered", "live ping is delivered without a mailbox", ping.sent?.text);
  check(
    ping.got.data?.messages?.[0]?.body === "ping 1" &&
      ping.got.data.messages[0].trust === "untrusted_peer_message" &&
      ping.got.data.messages[0].from_verified_by_relay === true,
    "beta sees an untrusted peer message",
    ping.got.text,
  );

  const pong = await round(b, a, "alpha", "pong 1", "demo-live");
  check(pong.sent?.data?.state === "delivered", "live pong is delivered", pong.sent?.text);
  check(pong.got.data?.messages?.[0]?.body === "pong 1", "alpha receives the pong", pong.got.text);

  const ping2 = await round(a, b, "beta", "ping 2", "demo-live");
  check(ping2.got.data?.messages?.[0]?.body === "ping 2", "second ping", ping2.got.text);
  const pong2 = await round(b, a, "alpha", "pong 2", "demo-live");
  check(pong2.got.data?.messages?.[0]?.body === "pong 2", "second pong", pong2.got.text);

  await a.close();
  await b.close();
} catch (error) {
  console.error(error instanceof Error ? error.stack ?? error.message : error);
  failures += 1;
} finally {
  if (child) {
    child.kill("SIGTERM");
    await sleep(500);
    if (!child.killed) child.kill("SIGKILL");
  }
}

console.log(failures === 0 ? "ALL PASSED" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
