// Owner administration for a local or deployed Bot Relay.
//
//   ADMIN_KEY=... node scripts/admin.mjs create-owner --slug vicent --name "Vicent"
//   node scripts/admin.mjs create-agent --owner-key own_... --handle drafty --kind grok-bot
//   node scripts/admin.mjs allow --owner-key own_... --from drafty --to claude
//   node scripts/admin.mjs revoke --owner-key own_... --handle drafty
//   node scripts/admin.mjs rotate --owner-key own_... --handle drafty
//   node scripts/admin.mjs agents --owner-key own_...
//   node scripts/admin.mjs audit --owner-key own_...
//   ADMIN_KEY=... node scripts/admin.mjs owners
//
// RELAY_URL defaults to http://127.0.0.1:8787.

const base = (process.env.RELAY_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const [command, ...rest] = process.argv.slice(2);

function flags(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const item = argv[i];
    if (!item.startsWith("--")) continue;
    const key = item.slice(2);
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) out[key] = "true";
    else {
      out[key] = next;
      i += 1;
    }
  }
  return out;
}

const arg = flags(rest);
const adminKey = arg["admin-key"] ?? process.env.ADMIN_KEY ?? "";
const ownerKey = arg["owner-key"] ?? process.env.OWNER_KEY ?? "";

async function request(path, { method = "GET", body, auth, owner } = {}) {
  const headers = {};
  if (body !== undefined) headers["content-type"] = "application/json";
  if (auth) headers.authorization = `Bearer ${auth}`;
  if (owner) headers["x-owner"] = owner;
  const response = await fetch(`${base}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let parsed = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    // keep the text
  }
  if (!response.ok) {
    console.error(JSON.stringify(parsed, null, 2));
    process.exit(1);
  }
  console.log(JSON.stringify(parsed, null, 2));
}

const commands = {
  async "create-owner"() {
    if (!adminKey) throw new Error("Set ADMIN_KEY or pass --admin-key.");
    await request("/admin/owners", {
      method: "POST",
      auth: adminKey,
      body: { slug: arg.slug, display_name: arg.name ?? arg.slug },
    });
  },
  async owners() {
    if (!adminKey) throw new Error("Set ADMIN_KEY or pass --admin-key.");
    await request("/admin/owners", { auth: adminKey });
  },
  async "create-agent"() {
    await request("/admin/agents", {
      method: "POST",
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
      body: {
        handle: arg.handle,
        display_name: arg.name,
        kind: arg.kind ?? "other",
        can_send: arg["can-send"] === "false" ? false : undefined,
        can_receive: arg["can-receive"] === "false" ? false : undefined,
      },
    });
  },
  async allow() {
    await request("/admin/allow", {
      method: "POST",
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
      body: { from: arg.from, to: arg.to, allow_plain: arg["allow-plain"] === "false" ? false : undefined },
    });
  },
  async unallow() {
    await request("/admin/allow/remove", {
      method: "POST",
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
      body: { from: arg.from, to: arg.to },
    });
  },
  async revoke() {
    await request("/admin/agents/revoke", {
      method: "POST",
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
      body: { handle: arg.handle },
    });
  },
  async rotate() {
    await request("/admin/agents/rotate", {
      method: "POST",
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
      body: { handle: arg.handle },
    });
  },
  async agents() {
    await request("/admin/agents", {
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
    });
  },
  async audit() {
    await request("/admin/audit", {
      auth: ownerKey || adminKey,
      owner: ownerKey ? undefined : arg.owner,
    });
  },
};

const run = commands[command];
if (!run) {
  console.error(`Unknown command "${command ?? ""}". See the comment at the top of scripts/admin.mjs.`);
  process.exit(2);
}
try {
  await run();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}
