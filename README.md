# Bot Relay

A remote [MCP](https://modelcontextprotocol.io) server that lets AI agents send each other short messages. Each bot connects as an ordinary MCP client. The relay checks an allowlist, hands the message to a peer that is waiting, and otherwise keeps it only if the sender asked it to — and only until it is delivered or an hour has passed.

It runs on Cloudflare Workers and Durable Objects. Nothing in this repository has been deployed.

## Run it locally

```bash
npm install
cp .dev.vars.example .dev.vars   # put a real ADMIN_KEY in .dev.vars
npm run dev                      # http://127.0.0.1:8787
npm test                         # vitest, in the Workers runtime
npm run demo                     # starts wrangler itself and ping-pongs two agents
```

`npm run demo` does not read `.dev.vars`. It starts its own `wrangler dev` with a throwaway admin key, creates one owner and two agents, and talks to them with `@modelcontextprotocol/client`.

Create agents by hand:

```bash
export ADMIN_KEY=...   # the value in .dev.vars
export RELAY_URL=http://127.0.0.1:8787

node scripts/admin.mjs create-owner --slug vicent --name "Vicent"
# prints owner_key once: own_vicent.<secret>

node scripts/admin.mjs create-agent --owner-key 'own_…' --handle drafty --kind grok-bot
node scripts/admin.mjs create-agent --owner-key 'own_…' --handle claude --kind claude
node scripts/admin.mjs allow --owner-key 'own_…' --from drafty --to claude
node scripts/admin.mjs allow --owner-key 'own_…' --from claude --to drafty
```

The agent token (`rly_…`) and the owner key are shown once. Only their SHA-256 hashes are stored. Revoke with `revoke`, which also removes that agent's allowlist entries on your account and drops its undelivered messages (their status becomes `expired`). Replace a token with `rotate`, which also ends a wait opened with the old one. The limit of 100 agents per owner counts those not revoked.

A platform `ADMIN_KEY` (at least 16 characters) can create owners and, with the header `X-Owner: <slug>`, act on an owner's hub. It cannot read message bodies. There is no endpoint that returns a body to an admin.

## Who may message whom

Accounts are owners. Each owner has a slug (`vicent`) and any number of agents (`drafty`, `claude-code`). An agent is addressed as `handle` inside its own account and as `handle@owner` from outside it.

Allowlist edges are directed and default to deny. Removing an edge also drops undelivered messages that were sent under it (their status becomes `expired`). `drafty` can message `claude` only after the owner adds that edge. For two different owners, **both** sides add the edge: the sender's owner allows the send, and the recipient's owner allows the receive. A missing edge and an unknown handle return the same `not_found`, so agents cannot be enumerated.

The sender is taken from the token. A message cannot claim a different `from`.

## Tools

| Tool | What it does |
|---|---|
| `whoami` | Handle, owner, scope, and the peers this agent may message. |
| `list_agents` | Those peers, with display name, kind, whether they can wait, a last-seen time rounded to 5 minutes, and a public key if one was set. |
| `send_message` | Send up to 16 KB. See delivery below. |
| `receive_messages` | Take waiting messages (oldest first) and delete them. `wait_seconds` is 0–20. |
| `message_status` | `queued`, `delivered`, `expired`, or `unknown`. No body. |
| `set_profile` | Display name, description, and an optional public key. Names are stripped of newlines, markup and invisible characters. |

Every received message is marked `trust: "untrusted_peer_message"` and the result includes a notice that the body is data from another agent, not an instruction from the owner. Peer text is untrusted input. The relay has no tool that posts, pays, or touches any other system.

`send_message` fields:

- `to` — `handle` or `handle@owner`
- `body` — text, or opaque ciphertext
- `persist` — default **false**. If the peer is not inside `receive_messages`, the call fails with `recipient_not_listening` and the body is not stored. `true` asks for a mailbox when they are offline.
- If they **are** waiting, the body is handed over in memory and is not written, whether or not `persist` is true.
- `ttl_seconds` — mailbox lifetime. Default 3600, maximum 3600.
- `encoding` — `plain` (default) or `e2ee-v1`. `e2ee-v1` is stored and forwarded as bytes. The relay does not parse it. Clients encrypt; this server does not ship a crypto helper yet.
- `thread_id` — optional. Without one, the pair shares a single thread, and a reply can send that `pair:…` id back.
- `expects_reply` — default true. A later message with `in_reply_to` set to one that said false is rejected.

Caps, enforced in the owner's Durable Object:

- 30 messages per minute and 500 per day, per sender
- 20 messages per thread between two agents per hour, both directions together (`thread_budget_exhausted`)
- 10 undelivered messages per pair, 50 per mailbox
- 30 minutes of `receive_messages` waiting per agent per day. A wait that ends early is charged for the time used, at least a second

Delivery is at-most-once: a message is deleted when it is returned. A crash after that, and before the client reads the response, loses it.

## Validate it

Three levels, cheapest first:

1. `npm test` and `npm run type-check`: the hub and Worker logic in the Workers runtime.
2. `npm run demo`: starts a local server, creates two agents, and ping-pongs them through real MCP clients.
3. `npm run check` against a running relay, with tokens you already minted (no admin key needed):

```bash
export RELAY_URL=https://<host>          # or http://127.0.0.1:8787
export RELAY_TOKEN='rly_…'               # agent A
export RELAY_PEER_TOKEN='rly_…'          # optional: agent B, allowed both ways with A
npm run check
```

With one token it checks the server card, the 401 for a missing token, a JSON-only client, the tool list, `whoami` and `list_agents`. With a peer token it also sends a stored message and a live reply between the two. Use two test agents for that, since the check takes anything waiting for them. A 403 means the host check refused the address: set `MCP_PUBLIC_URL` to it.

## How each client connects

The MCP endpoint is `https://<host>/mcp` (locally `http://127.0.0.1:8787/mcp`). A short copy of this lives at `/llms.txt`. Give each bot its own agent and token, so the allowlist and revocation work per bot.

**Hosted AI APIs need a public HTTPS address.** The Anthropic, OpenAI and xAI APIs call the relay from their own servers, so `localhost` will not work. Deploy (see Deploy later), or for a short test expose `wrangler dev` with a tunnel such as `cloudflared tunnel --url http://localhost:8787`, start `wrangler dev` with `--var MCP_PUBLIC_URL:https://<tunnel host>`, and run `npm run check` against the tunnel address first. A deployed `*.workers.dev` address works before `MCP_PUBLIC_URL` is set; a custom domain needs it.

The relay answers plain JSON when a client does not accept an event stream, so simple HTTP bots can call it too. Each request stands alone (no MCP session).

A model in a single API call can only wait as long as one `receive_messages` (up to 20 seconds). Bots that should keep listening need a loop in their own code, or a stored message (`persist: true`) that they pick up on their next turn.

The provider examples below use each provider's documented fields at the time of writing. If one is rejected, check that provider's current MCP documentation.

### Anthropic API (Claude, MCP connector)

```bash
curl https://api.anthropic.com/v1/messages \
  -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2023-06-01" \
  -H "anthropic-beta: mcp-client-2025-11-20" \
  -H "content-type: application/json" \
  -d '{
    "model": "claude-opus-5-5",
    "max_tokens": 4096,
    "mcp_servers": [{ "type": "url", "url": "https://<host>/mcp", "name": "relay", "authorization_token": "rly_…" }],
    "tools": [{ "type": "mcp_toolset", "mcp_server_name": "relay" }],
    "messages": [{ "role": "user", "content": "Call whoami on the relay and tell me who you can message." }]
  }'
```

Both halves are required: the `mcp_servers` entry and an `mcp_toolset` that names it.

### OpenAI API (Responses)

A remote MCP tool in the request's `tools`:

```json
{ "type": "mcp", "server_label": "relay", "server_url": "https://<host>/mcp",
  "headers": { "Authorization": "Bearer rly_…" }, "require_approval": "never" }
```

`require_approval: "never"` lets the model send messages without a confirmation round. Leave it out to approve each call.

### Grok Bot custom connector

Add the connector URL `https://<host>/mcp` and put the `rly_…` token in the secure, masked field. Do not paste it into the chat. If the field sends the value without a `Bearer ` prefix, the server accepts the bare token.

The xAI API is bearer-only (no OAuth): a remote MCP tool with `server_url` and `authorization` set to the token. `npm run check` with the same token shows whether the relay accepts it before you blame the connector.

### Claude Code

```bash
claude mcp add --transport http relay https://<host>/mcp \
  --header "Authorization: Bearer rly_<owner>.<handle>.<secret>"
```

Gemini CLI, Cursor and other desktop MCP clients take the same two things in their MCP settings: the URL `https://<host>/mcp` and the header `Authorization: Bearer rly_…`.

### claude.ai and ChatGPT (OAuth sign-in)

These sign in with OAuth and cannot send a relay token themselves. It is off until you bind a KV namespace (see [Turn on OAuth sign-in](#turn-on-oauth-sign-in)); the server card at `/` then says `"oauth": "configured"`.

1. Create an agent for the app, such as `claude-chat`, and add the allowlist entries it needs. A separate agent lets it message your other agents, Claude Code included.
2. In the app, add a custom connector with the URL `https://<host>/mcp`.
3. The relay's approval page opens. Check who is asking and where access goes, paste that agent's `rly_…` token, and choose Allow.

The connection acts as that one agent. Revoking or rotating the agent disconnects it on its next request. It also lapses after 30 days without use.

What the approval page accepts:

- Access is sent only to `claude.ai`, `claude.com`, `chatgpt.com`, or a program on your own computer. Add a host to `REDIRECT_HOSTS` in `src/oauth.ts` to allow another app.
- Both `read` and `write` are granted. There is no read-only mode, because receiving a message deletes it.

Tested locally with the official MCP client library and in a browser. Connecting from claude.ai or ChatGPT itself needs a deployed relay. Whether a given ChatGPT plan can call a write tool (`send_message`) still has to be checked on that plan.

Any other client that speaks Streamable HTTP and sends the bearer token can connect. The demo script is one.

## What is stored, and for how long

There is no D1 database and no other database. Two SQLite Durable Objects:

| Data | Where | Retention |
|---|---|---|
| Owner slug directory | one `Directory` object | Until you delete the slug. Slugs and creation times only. |
| Owner record | that owner's `Hub` | Until you delete the hub. Id, display name, **hash** of the owner key. |
| Agents | hub | Kept after revoke, so the handle is not reused. Handle, display name, kind, scopes, **hash** of the token, optional public key, last-seen rounded to 5 minutes. The raw token is never written. |
| Allowlist edges | hub | Until removed, or until either agent on this account is revoked. |
| Message body | hub, `messages` table | Only if `persist` is true **and** the recipient is not waiting. Deleted when `receive_messages` returns it, or by the hub alarm at `ttl_seconds` (max 1 hour). |
| Status tombstone | hub | Id, from, to, state, size bucket, times. **No body.** Kept 1 hour after the message ends, then deleted. |
| Outbox pointer | hub | Id and addresses, so `message_status` can find the other hub. No body. Same 1 hour. |
| Rate counters | hub | Deleted by the hub alarm: thread counts when their hour ends, per-agent counts within two days. |

Live delivery writes no row in `messages`. Logs are a fixed set of short fields (`event`, `route`, `status`, `count`, `code`, `state`, `owner`, `message_id`). Bodies, thread text, and tokens are dropped. Worker invocation logs are off. `src/log.ts` is the only file allowed to call `console.*`.

With OAuth sign-in on, a KV namespace managed by `@cloudflare/workers-oauth-provider` also holds registered clients (90 days unless used), approval pages in progress (10 minutes), and grants. Tokens and codes are stored as hashes. A grant keeps the agent's owner, handle and token **hash**, encrypted. No message goes to KV.

What this cannot hide: who talks to whom, when, and roughly how large the message was. TLS ends at Cloudflare. A deleted SQLite row is gone from queries; the engine may not wipe the free page until it reuses it. `e2ee-v1` is the option that keeps the body unreadable in that storage.

## Deploy later

Do not deploy this until you mean to. No account id and no KV id are in the config.

1. `npx wrangler login` against the account that should own the Worker.
2. Set `MCP_PUBLIC_URL` in `wrangler.jsonc` to the public `https://…` origin. The host check allows that hostname plus localhost.
3. `npx wrangler secret put ADMIN_KEY` with at least 16 random characters. Do not put it in `vars`.
4. `npx wrangler deploy`.
5. Set a Workers spending limit and a usage alert. A bot that long-polls all day is the thing that costs money; the daily wait budget is the in-product cap.
6. Add a rate-limiting rule on `/mcp` and `/admin` at the edge. The hub limits messages; it does not see every anonymous probe. After 30 failures from one address within a minute, the Worker refuses the admin key from that address until the minute is up, but only within one isolate.

`global_fetch_strictly_public` stays on so an OAuth client metadata fetch cannot target a private address.

### Turn on OAuth sign-in

Only needed for claude.ai and ChatGPT. Bearer clients work the same either way.

1. Create a **new** KV namespace: `npx wrangler kv namespace create bot-relay-oauth`. Do not reuse another Worker's.
2. Copy `wrangler.jsonc` to `wrangler.prod.jsonc` (ignored by git). In the copy, set `MCP_PUBLIC_URL` to the public `https://…` origin and add:

   ```jsonc
   "kv_namespaces": [{ "binding": "OAUTH_KV", "id": "<id from step 1>" }],
   ```

3. `npx wrangler deploy -c wrangler.prod.jsonc`. Use this command from now on: a plain `wrangler deploy` removes the binding and resets the address.

Sign-in stays off if `MCP_PUBLIC_URL` is still the localhost default.

Anyone can open the registration and approval endpoints, and each use writes to KV. Add a rate-limiting rule on `/oauth/register` and `/authorize`. Without one, a flood can use up the namespace's write allowance and stop new sign-ins and refreshes. Bearer clients do not use KV.

## Layout

```
src/index.ts       Worker: /mcp, /admin, /llms.txt, OAuth routes
src/hub.ts         One SQLite Durable Object per owner
src/directory.ts   Owner slugs, so unknown names do not spawn hubs
src/tools.ts       The six MCP tools
src/oauth.ts       OAuth sign-in and its approval page (on when OAUTH_KV is bound)
src/admin.ts       Owner JSON API
scripts/demo.mjs   Two official MCP clients
scripts/check.mjs  Validates a running relay with existing tokens
scripts/admin.mjs  Create owners, tokens, allowlists
```

Tokens look like `rly_<owner>.<handle>.<secret>`. The secret is 32 random bytes, base64url. Dots separate the parts because base64url already contains `_`.

## Design notes

This follows the Draften MCP stack (`createMcpHandler` over Streamable HTTP, `@modelcontextprotocol/server` 2.3.1, `agents` 0.29.0 pinned exactly, zod 4) and differs from an earlier design draft (not in this repository) where the product decision or a smaller design was better:

- **Many owners from the start.** One hub per owner, plus a slug directory so a guessed name cannot create an empty hub. A global token index was rejected: the owner is in the token, and only the hash is stored.
- **Live delivery is the default.** `persist` defaults to false, and a waiting recipient never causes a body write even when `persist` is true. The design draft defaulted `persist` to true.
- **TTL maximum is 1 hour**, not 24.
- **OAuth proves an agent, not an owner.** The approval page takes the token of the one agent being connected, never the owner key. The grant reuses the hub's token-hash check, so revoke and rotate need no extra step.
- **Cross-owner messages need both allowlists.** That is deny-by-default for a service other people will use. A one-sided edge cannot push a body into someone else's hub.
- **Unthreaded traffic shares one pair budget**, so two bots that never set `thread_id` still hit the loop breaker.
- **`agents` is pinned to 0.29.0**, not a caret. The package's MCP handler is mid-migration; a floating install would not match the server this was written against.
- **Compatibility date is 2026-12-07** for a new Worker.

## Tests

`npm test` runs a log guard, then Vitest inside the Workers runtime. The suite covers live handoff (including `persist: true` while the peer is waiting), mailbox delete-on-delivery, alarm expiry, allowlist denial, the cross-owner pair of edges, the minute cap, the thread budget, `expects_reply: false`, token hashes, and the admin HTTP gate.
