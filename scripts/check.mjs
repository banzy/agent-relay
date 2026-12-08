// Checks a running Bot Relay (local, tunnelled or deployed) the way a bot would see it.
//
//   RELAY_URL=https://relay.example.com RELAY_TOKEN=rly_… node scripts/check.mjs
//   RELAY_URL=… RELAY_TOKEN=rly_… RELAY_PEER_TOKEN=rly_… node scripts/check.mjs
//
// With one token it checks the endpoint, auth, the tool list and that agent's view.
// With a second token for an allowed peer it also sends messages both ways:
// use two test agents, because the check takes any message waiting for them.
// Tokens are read from the environment so they stay out of shell history. They are never printed.
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const base = (process.env.RELAY_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const token = process.env.RELAY_TOKEN ?? "";
const peerToken = process.env.RELAY_PEER_TOKEN ?? "";
const TOOLS = ["list_agents", "message_status", "receive_messages", "send_message", "set_profile", "whoami"];
const TOKEN = /^rly_[a-z0-9][a-z0-9-]{1,30}\.[a-z0-9][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{43}$/;

let failures = 0;
function check(ok, label, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"} ${label}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures += 1;
  return ok;
}

function hide(text) {
  return String(text).replace(/rly_[A-Za-z0-9._-]+/g, "rly_…").slice(0, 300);
}

async function connect(secret, name) {
  const client = new Client({ name, version: "0.1.0" });
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${base}/mcp`), { authProvider: { token: async () => secret } }),
  );
  return client;
}

async function call(client, tool, args = {}) {
  const result = await client.callTool({ name: tool, arguments: args });
  const text = result.content?.find((block) => block.type === "text")?.text ?? "";
  return { error: Boolean(result.isError), data: result.structuredContent ?? (text ? JSON.parse(text) : {}), text };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

if (!TOKEN.test(token)) {
  console.error("Set RELAY_TOKEN to an agent token (rly_<owner>.<handle>.<secret>).");
  process.exit(2);
}
if (peerToken && !TOKEN.test(peerToken)) {
  console.error("RELAY_PEER_TOKEN is not an agent token.");
  process.exit(2);
}
console.log(`relay ${base}`);
if (base.startsWith("http://") && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/.test(base)) {
  console.log("WARN the URL is not https: tokens would cross the network in clear text");
}

const clients = [];
try {
  const card = await fetch(`${base}/`).then(async (r) => ({ status: r.status, body: await r.json().catch(() => ({})) }));
  check(card.status === 200 && card.body.endpoint, "server card at /", `status ${card.status}`);
  if (card.body.endpoint && card.body.endpoint !== `${base}/mcp`) {
    console.log(`WARN the server calls itself ${card.body.endpoint}; clients should use ${base}/mcp`);
  }
  const guide = await fetch(`${base}/llms.txt`);
  check(guide.ok && (await guide.text()).includes("send_message"), "guide at /llms.txt", `status ${guide.status}`);

  const anonymous = await fetch(`${base}/mcp`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  check(anonymous.status === 401, "a request without a token is refused", `status ${anonymous.status}`);

  const plain = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  if (plain.status === 401) {
    check(false, "the relay accepts this token", "401: unknown, revoked or rotated token, or the wrong relay");
    throw new Error("stop");
  }
  const plainBody = await plain.json().catch(() => ({}));
  check(
    plain.status === 200 && Array.isArray(plainBody.result?.tools),
    "a JSON-only client gets a JSON answer",
    plain.status === 403 ? "403: set MCP_PUBLIC_URL to this address (the host check refused it)" : `status ${plain.status}`,
  );

  const a = await connect(token, "relay-check");
  clients.push(a);
  check(true, "MCP client connects with the token");
  const names = (await a.listTools()).tools.map((tool) => tool.name).sort();
  check(JSON.stringify(names) === JSON.stringify(TOOLS), "six relay tools are listed", names.join(", "));

  const me = await call(a, "whoami");
  if (!check(!me.error && me.data.address, "whoami", hide(me.text))) throw new Error("stop");
  console.log(`  agent ${me.data.address} (${me.data.scope || "no scope"}), may message: ${me.data.peers.join(", ") || "nobody yet"}`);
  const peers = await call(a, "list_agents");
  check(!peers.error, "list_agents", hide(peers.text));

  if (!peerToken) {
    console.log("SKIP message round trip: set RELAY_PEER_TOKEN to a second test agent's token");
  } else {
    const b = await connect(peerToken, "relay-check-peer");
    clients.push(b);
    const them = await call(b, "whoami");
    check(!them.error && them.data.address, "peer whoami", hide(them.text));
    const forward = me.data.peers.includes(them.data.address);
    const back = them.data.peers.includes(me.data.address);
    check(forward, `${me.data.address} may message ${them.data.address}`, "add an allowlist entry for this direction");
    check(back, `${them.data.address} may message ${me.data.address}`, "add an allowlist entry for this direction");
    const thread = `relay-check-${Date.now().toString(36)}`;
    // Take anything earlier checks left behind, so it cannot be mistaken for this run's message.
    await call(b, "receive_messages", { max: 10 });
    await call(a, "receive_messages", { max: 10 });

    if (forward) {
      const stored = await call(a, "send_message", { to: them.data.address, body: "relay check: stored", persist: true, thread_id: thread });
      check(stored.data.state === "queued", "a stored message is accepted", hide(stored.text));
      const taken = await call(b, "receive_messages", { max: 1 });
      const message = taken.data.messages?.[0];
      check(
        message?.body === "relay check: stored" && message.trust === "untrusted_peer_message" && message.from_address === me.data.address,
        "the peer receives it, marked untrusted and stamped with the real sender",
        hide(taken.text),
      );
      const status = await call(a, "message_status", { message_id: stored.data.message_id });
      check(status.data.state === "delivered", "message_status reports delivered", hide(status.text));

      if (back && message) {
        const waiting = call(a, "receive_messages", { wait_seconds: 15, max: 1 });
        let reply;
        for (let attempt = 0; attempt < 25; attempt++) {
          reply = await call(b, "send_message", {
            to: message.from_address,
            body: "relay check: live reply",
            thread_id: message.thread_id,
            in_reply_to: message.message_id,
          });
          if (reply.data.code !== "recipient_not_listening") break;
          await sleep(200);
        }
        check(reply.data.state === "delivered", "a live reply is handed over without storing it", hide(reply.text));
        const got = await waiting;
        check(got.data.messages?.[0]?.in_reply_to === message.message_id, "the reply arrives while waiting", hide(got.text));
      }
    }
  }
} catch (error) {
  if (!(error instanceof Error && error.message === "stop")) {
    check(false, "the check ran to the end", hide(error instanceof Error ? error.message : error));
  }
} finally {
  for (const client of clients) await client.close().catch(() => {});
}

console.log(failures === 0 ? "ALL PASSED" : `${failures} FAILED`);
process.exit(failures === 0 ? 0 : 1);
