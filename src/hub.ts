import { DurableObject } from "cloudflare:workers";

import { formatAddress, normalizeThread, pairThread, parseAddress, type Address } from "./address";
import { HANDLE } from "./bearer";
import { mintMessageId } from "./crypto";
import { LIMITS, NOT_FOUND, UNTRUSTED_NOTICE } from "./limits";
import { logEvent } from "./log";
import { RelayError, fail, type Err } from "./relay-error";
import { byteLength, bytesBucket, sanitizePublicKey, sanitizeText } from "./text";

type AgentRow = {
  handle: string;
  display_name: string;
  description: string;
  kind: string;
  token_hash: string;
  can_send: number;
  can_receive: number;
  public_key: string | null;
  created_at: number;
  last_seen: number;
  revoked: number;
};

type EdgeRow = {
  from_owner: string;
  from_handle: string;
  to_owner: string;
  to_handle: string;
  allow_plain: number;
};

type TombRow = {
  id: string;
  from_owner: string;
  from_handle: string;
  to_owner: string;
  to_handle: string;
  thread_id: string;
  state: string;
  expects_reply: number;
  bytes_bucket: number;
  created_at: number;
  ended_at: number;
  purge_at: number;
};

export type AgentIdentity = {
  owner: string;
  handle: string;
  address: string;
  displayName: string;
  description: string;
  kind: string;
  canSend: boolean;
  canReceive: boolean;
  publicKey: string | null;
  lastSeen: string | null;
};

export type Envelope = {
  message_id: string;
  from: string;
  from_owner: string;
  from_address: string;
  from_verified_by_relay: true;
  trust: "untrusted_peer_message";
  thread_id: string;
  in_reply_to: string | null;
  sent_at: string;
  expires_at: string;
  encoding: "plain" | "e2ee-v1";
  body: string;
};

export type SendInput = {
  to: string;
  body: string;
  threadId?: string;
  inReplyTo?: string;
  expectsReply?: boolean;
  ttlSeconds?: number;
  persist?: boolean;
  encoding?: string;
};

export type SendResult = { ok: true; message_id: string; state: "delivered" | "queued" } | Err;

export type ReceiveResult = { ok: true; messages: Envelope[]; notice: string } | Err;

export type StatusResult =
  | {
      ok: true;
      message_id: string;
      state: "queued" | "delivered" | "expired" | "unknown";
      from?: string;
      to?: string;
      bytes_bucket?: number;
    }
  | Err;

export type PeerCard = {
  handle: string;
  owner: string;
  address: string;
  display_name: string;
  kind: string;
  can_wait: boolean;
  last_seen: string | null;
  public_key: string | null;
};

type Delivery = {
  id: string;
  fromOwner: string;
  fromHandle: string;
  toHandle: string;
  threadId: string;
  inReplyTo: string | null;
  expectsReply: boolean;
  encoding: "plain" | "e2ee-v1";
  body: string;
  persist: boolean;
  createdAt: number;
  expiresAt: number;
};

type Waiter = {
  resolve: (result: ReceiveResult) => void;
  timer: ReturnType<typeof setTimeout>;
};

const KINDS = new Set(["grok-bot", "claude", "chatgpt", "other"]);
const HASH = /^[a-f0-9]{64}$/;
const REPLY_ID = /^msg_[A-Za-z0-9_-]{10,80}$/;

/**
 * One hub per owner. It holds that owner's agents, allowlist, rate counters,
 * and — only when a sender asks to store a message the recipient is not waiting for —
 * the message body. A live handoff resolves an in-memory waiter and writes no body.
 */
export class Hub extends DurableObject<Env> {
  #waiters = new Map<string, Waiter>();
  #events: string[] = [];
  /** Unfinished sends per agent, so concurrent sends cannot all pass the same rate count. */
  #inFlight = new Map<string, number>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.#schema();
    });
  }

  async alarm(): Promise<void> {
    await this.#purge(Date.now());
  }

  async provision(input: {
    slug: string;
    displayName: string;
    ownerKeyHash: string;
  }): Promise<{ ok: true; slug: string } | Err> {
    try {
      if (!HANDLE.test(input.slug)) throw new RelayError("invalid_argument", "Invalid owner slug.");
      if (!HASH.test(input.ownerKeyHash)) throw new RelayError("invalid_argument", "Invalid owner key.");
      if (this.#meta("slug")) throw new RelayError("conflict", "Owner already exists.");
      const named = (this.ctx.id as { name?: string }).name;
      if (named && named !== input.slug) {
        throw new RelayError("invalid_argument", "Owner slug does not match this hub.");
      }
      const display = sanitizeText(input.displayName || input.slug, LIMITS.displayNameMax) || input.slug;
      const now = String(Date.now());
      this.#putMeta("slug", input.slug);
      this.#putMeta("display_name", display);
      this.#putMeta("owner_key_hash", input.ownerKeyHash);
      this.#putMeta("created_at", now);
      this.#note({ event: "provision", owner: input.slug, count: 1 });
      return { ok: true, slug: input.slug };
    } catch (error) {
      return fail(error);
    }
  }

  async authenticateOwnerHash(hash: string): Promise<{ slug: string; displayName: string } | null> {
    if (!HASH.test(hash) || this.#meta("owner_key_hash") !== hash) return null;
    const slug = this.#meta("slug");
    if (!slug) return null;
    return { slug, displayName: this.#meta("display_name") ?? slug };
  }

  async authenticateAgentHash(hash: string): Promise<AgentIdentity | null> {
    try {
      return this.#identity(this.#requireAgent(hash));
    } catch {
      return null;
    }
  }

  async agentActive(handle: string): Promise<boolean> {
    if (!HANDLE.test(handle)) return false;
    const row = this.#agent(handle);
    return Boolean(row && row.revoked === 0);
  }

  async createAgent(input: {
    handle: string;
    displayName?: string;
    kind?: string;
    canSend?: boolean;
    canReceive?: boolean;
    tokenHash: string;
  }): Promise<{ ok: true; handle: string; address: string } | Err> {
    try {
      const owner = this.#slug();
      const handle = input.handle.trim().toLowerCase();
      if (!HANDLE.test(handle)) throw new RelayError("invalid_argument", "Invalid handle.");
      if (!HASH.test(input.tokenHash)) throw new RelayError("invalid_argument", "Invalid token hash.");
      if (this.#agent(handle)) throw new RelayError("conflict", "That handle is already registered.");
      const count = this.#count("SELECT COUNT(*) AS n FROM agents WHERE revoked = 0");
      if (count >= LIMITS.maxAgents) throw new RelayError("conflict", "This owner has too many agents.");
      const kind = input.kind ?? "other";
      if (!KINDS.has(kind)) throw new RelayError("invalid_argument", "Unknown agent kind.");
      const display = sanitizeText(input.displayName?.trim() || handle, LIMITS.displayNameMax) || handle;
      this.ctx.storage.sql.exec(
        `INSERT INTO agents
          (handle, display_name, description, kind, token_hash, can_send, can_receive, public_key, created_at, last_seen, revoked)
         VALUES (?, ?, '', ?, ?, ?, ?, NULL, ?, 0, 0)`,
        handle,
        display,
        kind,
        input.tokenHash,
        input.canSend === false ? 0 : 1,
        input.canReceive === false ? 0 : 1,
        Date.now(),
      );
      this.#note({ event: "agent_created", owner, count: 1 });
      return { ok: true, handle, address: formatAddress(owner, handle) };
    } catch (error) {
      return fail(error);
    }
  }

  async revokeAgent(handle: string): Promise<{ ok: true } | Err> {
    try {
      const row = this.#agent(handle);
      if (!row) throw new RelayError("not_found", "Unknown agent.");
      this.ctx.storage.sql.exec(
        "UPDATE agents SET revoked = 1, token_hash = ? WHERE handle = ?",
        `revoked:${mintMessageId()}`,
        handle,
      );
      this.#dropWaiter(handle);
      const owner = this.#slug();
      // The handle is never registered again, so these entries could only take up room.
      this.ctx.storage.sql.exec(
        "DELETE FROM edges WHERE (from_owner = ? AND from_handle = ?) OR (to_owner = ? AND to_handle = ?)",
        owner,
        handle,
        owner,
        handle,
      );
      this.#note({ event: "agent_revoked", owner, count: 1 });
      await this.dropQueuedFrom(owner, handle);
      // The outbox outlives the longest message TTL, so it names every hub that may still hold one.
      const remote = this.ctx.storage.sql
        .exec<{ to_owner: string }>(
          "SELECT DISTINCT to_owner FROM outbox WHERE from_handle = ? AND to_owner != ?",
          handle,
          owner,
        )
        .toArray();
      try {
        for (const row of remote) await this.env.HUB.getByName(row.to_owner).dropQueuedFrom(owner, handle);
      } catch {
        throw new RelayError(
          "internal",
          "The agent is revoked, but some undelivered messages remain. Revoke again to retry.",
        );
      }
      return { ok: true };
    } catch (error) {
      return fail(error);
    }
  }

  /**
   * Drops undelivered messages from one sender, to every recipient here or to one.
   * Called when an agent is revoked or an allowlist entry is removed, on this hub or by another. Their status becomes expired.
   */
  async dropQueuedFrom(fromOwner: string, fromHandle: string, toHandle?: string): Promise<void> {
    const now = Date.now();
    const match = toHandle === undefined ? "" : " AND to_handle = ?";
    const params = toHandle === undefined ? [fromOwner, fromHandle] : [fromOwner, fromHandle, toHandle];
    this.ctx.storage.sql.exec(
      `UPDATE tombstones SET state = 'expired', ended_at = ?, purge_at = ?
       WHERE id IN (SELECT id FROM messages WHERE from_owner = ? AND from_handle = ?${match})`,
      now,
      now + LIMITS.tombstoneTtlMs,
      ...params,
    );
    this.ctx.storage.sql.exec(`DELETE FROM messages WHERE from_owner = ? AND from_handle = ?${match}`, ...params);
  }

  async rotateAgent(handle: string, tokenHash: string): Promise<{ ok: true } | Err> {
    try {
      if (!HASH.test(tokenHash)) throw new RelayError("invalid_argument", "Invalid token hash.");
      const row = this.#agent(handle);
      if (!row || row.revoked === 1) throw new RelayError("not_found", "Unknown agent.");
      this.ctx.storage.sql.exec("UPDATE agents SET token_hash = ? WHERE handle = ?", tokenHash, handle);
      this.#dropWaiter(handle);
      this.#note({ event: "agent_rotated", owner: this.#slug(), count: 1 });
      return { ok: true };
    } catch (error) {
      return fail(error);
    }
  }

  async grant(input: {
    fromOwner: string;
    fromHandle: string;
    toOwner: string;
    toHandle: string;
    allowPlain?: boolean;
  }): Promise<{ ok: true } | Err> {
    try {
      const owner = this.#slug();
      const edge = this.#checkedEdge(owner, input);
      if (edge.fromOwner === edge.toOwner && edge.fromHandle === edge.toHandle) {
        throw new RelayError("invalid_argument", "An agent cannot be allowed to message itself.");
      }
      if (edge.fromOwner === owner && !this.#isLive(edge.fromHandle)) {
        throw new RelayError("not_found", "Unknown sender on this account.");
      }
      if (edge.toOwner === owner && !this.#isLive(edge.toHandle)) {
        throw new RelayError("not_found", "Unknown recipient on this account.");
      }
      const exists = this.#edge(edge.fromOwner, edge.fromHandle, edge.toOwner, edge.toHandle);
      if (!exists && this.#count("SELECT COUNT(*) AS n FROM edges") >= LIMITS.maxEdges) throw new RelayError("conflict", "Too many allowlist entries.");
      this.ctx.storage.sql.exec(
        `INSERT INTO edges (from_owner, from_handle, to_owner, to_handle, allow_plain)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (from_owner, from_handle, to_owner, to_handle)
         DO UPDATE SET allow_plain = excluded.allow_plain`,
        edge.fromOwner,
        edge.fromHandle,
        edge.toOwner,
        edge.toHandle,
        input.allowPlain === false ? 0 : 1,
      );
      this.#note({ event: "grant", owner, count: 1 });
      return { ok: true };
    } catch (error) {
      return fail(error);
    }
  }

  async revokeGrant(input: {
    fromOwner: string;
    fromHandle: string;
    toOwner: string;
    toHandle: string;
  }): Promise<{ ok: true } | Err> {
    try {
      const owner = this.#slug();
      const edge = this.#checkedEdge(owner, input);
      this.ctx.storage.sql.exec(
        `DELETE FROM edges
         WHERE from_owner = ? AND from_handle = ? AND to_owner = ? AND to_handle = ?`,
        edge.fromOwner,
        edge.fromHandle,
        edge.toOwner,
        edge.toHandle,
      );
      // What the entry let through and is still waiting goes with it, wherever the recipient is.
      if (edge.toOwner === owner) {
        await this.dropQueuedFrom(edge.fromOwner, edge.fromHandle, edge.toHandle);
      } else {
        try {
          await this.env.HUB.getByName(edge.toOwner).dropQueuedFrom(edge.fromOwner, edge.fromHandle, edge.toHandle);
        } catch {
          throw new RelayError(
            "internal",
            "The entry is removed, but some undelivered messages remain. Remove it again to retry.",
          );
        }
      }
      return { ok: true };
    } catch (error) {
      return fail(error);
    }
  }

  async listAgents(): Promise<
    { ok: true; agents: Array<Record<string, string | boolean | null>> } | Err
  > {
    try {
      const owner = this.#slug();
      const agents = this.ctx.storage.sql
        .exec<AgentRow>("SELECT * FROM agents ORDER BY handle")
        .toArray()
        .map((row) => ({
          handle: row.handle,
          address: formatAddress(owner, row.handle),
          display_name: row.display_name,
          kind: row.kind,
          can_send: row.can_send === 1,
          can_receive: row.can_receive === 1,
          revoked: row.revoked === 1,
          public_key: row.public_key,
          last_seen: row.last_seen ? new Date(row.last_seen).toISOString() : null,
        }));
      return { ok: true, agents };
    } catch (error) {
      return fail(error);
    }
  }

  async listGrants(): Promise<{ ok: true; grants: Array<Record<string, string | boolean>> } | Err> {
    try {
      this.#slug();
      const grants = this.ctx.storage.sql
        .exec<EdgeRow>("SELECT * FROM edges ORDER BY from_owner, from_handle, to_owner, to_handle")
        .toArray()
        .map((row) => ({
          from: formatAddress(row.from_owner, row.from_handle),
          to: formatAddress(row.to_owner, row.to_handle),
          allow_plain: row.allow_plain === 1,
        }));
      return { ok: true, grants };
    } catch (error) {
      return fail(error);
    }
  }

  async audit(limit = 50): Promise<{ ok: true; events: Array<Record<string, string | number>> } | Err> {
    try {
      this.#slug();
      const capped = Math.max(1, Math.min(100, Math.floor(limit)));
      const events = this.ctx.storage.sql
        .exec<TombRow>(
          `SELECT id, from_owner, from_handle, to_owner, to_handle, state, bytes_bucket, created_at, ended_at
           FROM tombstones ORDER BY ended_at DESC LIMIT ?`,
          capped,
        )
        .toArray()
        .map((row) => ({
          message_id: row.id,
          from: formatAddress(row.from_owner, row.from_handle),
          to: formatAddress(row.to_owner, row.to_handle),
          state: row.state,
          bytes_bucket: row.bytes_bucket,
          created_at: new Date(row.created_at).toISOString(),
          ended_at: new Date(row.ended_at).toISOString(),
        }));
      return { ok: true, events };
    } catch (error) {
      return fail(error);
    }
  }

  async whoami(tokenHash: string): Promise<
    | { ok: true; agent: AgentIdentity; scope: string; peers: string[] }
    | Err
  > {
    try {
      const me = this.#requireAgent(tokenHash);
      const peers = await this.#peerCards(me);
      return {
        ok: true,
        agent: this.#identity(me),
        scope: scopeOf(me),
        peers: peers.map((peer) => peer.address),
      };
    } catch (error) {
      return fail(error);
    }
  }

  async listPeers(tokenHash: string): Promise<{ ok: true; agents: PeerCard[] } | Err> {
    try {
      const me = this.#requireAgent(tokenHash);
      return { ok: true, agents: await this.#peerCards(me) };
    } catch (error) {
      return fail(error);
    }
  }

  async setProfile(
    tokenHash: string,
    input: { displayName?: string; description?: string; publicKey?: string | null },
  ): Promise<{ ok: true; agent: AgentIdentity } | Err> {
    try {
      const me = this.#requireAgent(tokenHash);
      const display =
        input.displayName === undefined
          ? me.display_name
          : sanitizeText(input.displayName, LIMITS.displayNameMax) || me.handle;
      const description =
        input.description === undefined
          ? me.description
          : sanitizeText(input.description, LIMITS.descriptionMax);
      const publicKey =
        input.publicKey === undefined ? me.public_key : sanitizePublicKey(input.publicKey);
      this.ctx.storage.sql.exec(
        "UPDATE agents SET display_name = ?, description = ?, public_key = ? WHERE handle = ?",
        display,
        description,
        publicKey,
        me.handle,
      );
      const next = this.#agent(me.handle);
      if (!next) throw new RelayError("internal", "The relay could not complete that.");
      return { ok: true, agent: this.#identity(next) };
    } catch (error) {
      return fail(error);
    }
  }

  async send(tokenHash: string, input: SendInput): Promise<SendResult> {
    try {
      const me = this.#requireAgent(tokenHash);
      if (me.can_send !== 1) throw new RelayError("forbidden", "This agent is not allowed to send.");
      const owner = this.#slug();
      const from: Address = { owner, handle: me.handle };
      const to = parseAddress(input.to, owner);
      if (to.owner === from.owner && to.handle === from.handle) {
        throw new RelayError("invalid_argument", "Choose another agent.");
      }
      const encoding = normalizeEncoding(input.encoding);
      const body = input.body;
      if (typeof body !== "string" || body.length === 0) {
        throw new RelayError("invalid_argument", "Body is empty.");
      }
      const size = byteLength(body);
      if (size > LIMITS.bodyBytes) throw new RelayError("payload_too_large", "Body is larger than 16 KB.");
      const ttl = input.ttlSeconds ?? LIMITS.ttlDefault;
      if (!Number.isInteger(ttl) || ttl < 1 || ttl > LIMITS.ttlMax) {
        throw new RelayError("invalid_argument", "ttl_seconds must be from 1 to 3600.");
      }
      const threadId = normalizeThread(input.threadId, from, to);
      const inReplyTo = input.inReplyTo ?? null;
      if (inReplyTo !== null && !REPLY_ID.test(inReplyTo)) {
        throw new RelayError("invalid_argument", "in_reply_to is not a message id.");
      }
      const expectsReply = input.expectsReply !== false;
      const persist = input.persist === true;
      const now = Date.now();
      this.#assertRate(me.handle, now);
      const budget = budgetKey(threadId, from, to);
      this.#assertThread(budget, now);
      this.#assertReply(inReplyTo);
      const localEdge = this.#edge(from.owner, from.handle, to.owner, to.handle);
      if (!localEdge) throw new RelayError("not_found", NOT_FOUND);
      if (encoding === "plain" && localEdge.allow_plain !== 1) {
        throw new RelayError("plain_not_allowed", "This peer only accepts encrypted messages.");
      }
      const delivery: Delivery = {
        id: mintMessageId(),
        fromOwner: from.owner,
        fromHandle: from.handle,
        toHandle: to.handle,
        threadId,
        inReplyTo,
        expectsReply,
        encoding,
        body,
        persist,
        createdAt: now,
        expiresAt: now + ttl * 1000,
      };
      const release = this.#reserve(me.handle);
      let delivered;
      try {
        delivered =
          to.owner === owner ? await this.#deliver(delivery) : await this.#deliverRemote(to.owner, delivery);
        this.#incrementRate(me.handle, now);
        this.#incrementThread(budget, now);
      } finally {
        release();
      }
      await this.#outbox(delivery, to.owner);
      // A revocation or entry removal that ran while this send was away cannot have seen its message,
      // so the send cleans up after itself.
      if (to.owner !== owner && delivered.state === "queued") {
        const revoked = this.#agent(me.handle)?.revoked === 1;
        if (revoked || !this.#edge(from.owner, from.handle, to.owner, to.handle)) {
          await this.env.HUB.getByName(to.owner).dropQueuedFrom(owner, me.handle, revoked ? undefined : to.handle);
          throw revoked ? new RelayError("unauthorized", "Unknown token.") : new RelayError("not_found", NOT_FOUND);
        }
      }
      this.#note({
        event: "send",
        state: delivered.state,
        count: 1,
        owner,
        message_id: delivered.message_id,
      });
      return { ok: true, ...delivered };
    } catch (error) {
      if (error instanceof RelayError) {
        this.#note({ event: "send_rejected", code: error.code, count: 1, owner: this.#meta("slug") ?? "" });
      }
      return fail(error);
    }
  }

  async receive(
    tokenHash: string,
    input: { waitSeconds?: number; max?: number } = {},
  ): Promise<ReceiveResult> {
    try {
      const me = this.#requireAgent(tokenHash);
      if (me.can_receive !== 1) {
        throw new RelayError("forbidden", "This agent is not allowed to receive.");
      }
      const max = normalizeMax(input.max);
      const waitSeconds = normalizeWait(input.waitSeconds);
      // Armed before the queue is read: a wait writes a counter that has to be purged later.
      if (waitSeconds > 0) await this.#arm(Math.floor(Date.now() / LIMITS.dayMs) * LIMITS.dayMs + LIMITS.dayMs);
      const queued = this.#takeQueued(me.handle, max);
      if (queued.length > 0 || waitSeconds === 0) {
        return { ok: true, messages: queued, notice: UNTRUSTED_NOTICE };
      }
      const window = this.#chargeWait(me.handle, waitSeconds);
      this.#dropWaiter(me.handle);
      const startedAt = Date.now();
      return await new Promise<ReceiveResult>((resolve) => {
        const timer = setTimeout(() => {
          this.#waiters.delete(me.handle);
          resolve({ ok: true, messages: [], notice: UNTRUSTED_NOTICE });
        }, waitSeconds * 1000);
        this.#waiters.set(me.handle, {
          timer,
          resolve: (result) => {
            clearTimeout(timer);
            this.#waiters.delete(me.handle);
            this.#refundWait(me.handle, window, waitSeconds, Date.now() - startedAt);
            resolve(result);
          },
        });
      });
    } catch (error) {
      return fail(error);
    }
  }

  async messageStatus(tokenHash: string, messageId: string): Promise<StatusResult> {
    try {
      const me = this.#requireAgent(tokenHash);
      if (!REPLY_ID.test(messageId)) return { ok: true, message_id: messageId, state: "unknown" };
      const local = this.#tombstoneById(messageId);
      if (local && this.#involved(me.handle, local)) return this.#statusOf(local);
      const out = this.ctx.storage.sql
        .exec<{ id: string; to_owner: string; to_handle: string; from_handle: string }>(
          "SELECT id, to_owner, to_handle, from_handle FROM outbox WHERE id = ?",
          messageId,
        )
        .toArray()[0];
      if (!out || out.from_handle !== me.handle) return { ok: true, message_id: messageId, state: "unknown" };
      if (out.to_owner === this.#slug()) return { ok: true, message_id: messageId, state: "unknown" };
      const other = this.env.HUB.getByName(out.to_owner);
      return await other.tombstoneFor(messageId, this.#slug(), me.handle);
    } catch (error) {
      return fail(error);
    }
  }

  /** Called by the sender's hub. Checks the inbound edge, then hands off or stores. */
  async acceptDelivery(input: Delivery): Promise<SendResult> {
    try {
      const budget = budgetKey(
        input.threadId,
        { owner: input.fromOwner, handle: input.fromHandle },
        { owner: this.#slug(), handle: input.toHandle },
      );
      this.#assertThread(budget, Date.now());
      const delivered = await this.#deliver(input);
      this.#incrementThread(budget, Date.now());
      return { ok: true, ...delivered };
    } catch (error) {
      return fail(error);
    }
  }

  async tombstoneFor(messageId: string, fromOwner: string, fromHandle: string): Promise<StatusResult> {
    const row = this.#tombstoneById(messageId);
    if (!row || row.from_owner !== fromOwner || row.from_handle !== fromHandle) {
      return { ok: true, message_id: messageId, state: "unknown" };
    }
    return this.#statusOf(row);
  }

  /** Public profile, only when this owner has allowed that sender in. */
  async peerProfile(fromOwner: string, fromHandle: string, toHandle: string): Promise<PeerCard | null> {
    const edge = this.#edge(fromOwner, fromHandle, this.#slug(), toHandle);
    if (!edge) return null;
    const row = this.#agent(toHandle);
    if (!row || row.revoked === 1) return null;
    return this.#card(row);
  }

  async isListening(handle: string): Promise<boolean> {
    return this.#waiters.has(handle);
  }

  async recentEvents(): Promise<string[]> {
    return [...this.#events];
  }

  async #deliver(input: Delivery): Promise<{ message_id: string; state: "delivered" | "queued" }> {
    const recipient = this.#agent(input.toHandle);
    if (!recipient || recipient.revoked === 1 || recipient.can_receive !== 1) {
      throw new RelayError("not_found", NOT_FOUND);
    }
    const edge = this.#edge(input.fromOwner, input.fromHandle, this.#slug(), input.toHandle);
    if (!edge) throw new RelayError("not_found", NOT_FOUND);
    if (input.encoding === "plain" && edge.allow_plain !== 1) {
      throw new RelayError("plain_not_allowed", "This peer only accepts encrypted messages.");
    }
    const waiter = this.#waiters.get(input.toHandle);
    if (waiter) {
      const envelope = this.#envelope(input);
      this.#writeTombstone(input, "delivered", input.createdAt);
      waiter.resolve({ ok: true, messages: [envelope], notice: UNTRUSTED_NOTICE });
      await this.#arm(input.createdAt + LIMITS.tombstoneTtlMs);
      return { message_id: input.id, state: "delivered" };
    }
    if (!input.persist) {
      throw new RelayError(
        "recipient_not_listening",
        "That peer is not waiting, and this message was not stored.",
      );
    }
    const pair = this.#count(
      "SELECT COUNT(*) AS n FROM messages WHERE from_owner = ? AND from_handle = ? AND to_handle = ?",
      input.fromOwner,
      input.fromHandle,
      input.toHandle,
    );
    if (pair >= LIMITS.pendingPerPair) {
      throw new RelayError("mailbox_full", "Too many undelivered messages to that peer.");
    }
    const mailbox = this.#count("SELECT COUNT(*) AS n FROM messages WHERE to_handle = ?", input.toHandle);
    if (mailbox >= LIMITS.pendingPerMailbox) {
      throw new RelayError("mailbox_full", "That mailbox is full.");
    }
    this.ctx.storage.sql.exec(
      `INSERT INTO messages
        (id, from_owner, from_handle, to_handle, thread_id, in_reply_to, expects_reply, encoding, body, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      input.id,
      input.fromOwner,
      input.fromHandle,
      input.toHandle,
      input.threadId,
      input.inReplyTo,
      input.expectsReply ? 1 : 0,
      input.encoding,
      input.body,
      input.createdAt,
      input.expiresAt,
    );
    this.#writeTombstone(input, "queued", input.createdAt);
    await this.#arm(input.expiresAt);
    return { message_id: input.id, state: "queued" };
  }

  async #deliverRemote(
    owner: string,
    delivery: Delivery,
  ): Promise<{ message_id: string; state: "delivered" | "queued" }> {
    const other = this.env.HUB.getByName(owner);
    const accepted = await other.acceptDelivery(delivery);
    if (!accepted.ok) throw new RelayError(accepted.code, accepted.error);
    return { message_id: accepted.message_id, state: accepted.state };
  }

  #takeQueued(handle: string, max: number): Envelope[] {
    const pending = this.ctx.storage.sql
      .exec<{
        id: string;
        from_owner: string;
        from_handle: string;
        to_handle: string;
        thread_id: string;
        in_reply_to: string | null;
        expects_reply: number;
        encoding: string;
        body: string;
        created_at: number;
        expires_at: number;
      }>(
        `SELECT id, from_owner, from_handle, to_handle, thread_id, in_reply_to, expects_reply, encoding, body, created_at, expires_at
         FROM messages WHERE to_handle = ? AND expires_at > ? ORDER BY created_at ASC, id ASC LIMIT ?`,
        handle,
        Date.now(),
        max,
      )
      .toArray();
    const messages: Envelope[] = [];
    for (const row of pending) {
      const delivery: Delivery = {
        id: row.id,
        fromOwner: row.from_owner,
        fromHandle: row.from_handle,
        toHandle: row.to_handle,
        threadId: row.thread_id,
        inReplyTo: row.in_reply_to,
        expectsReply: row.expects_reply === 1,
        encoding: row.encoding === "e2ee-v1" ? "e2ee-v1" : "plain",
        body: row.body,
        persist: true,
        createdAt: row.created_at,
        expiresAt: row.expires_at,
      };
      this.#writeTombstone(delivery, "delivered", Date.now());
      this.ctx.storage.sql.exec("DELETE FROM messages WHERE id = ?", row.id);
      messages.push(this.#envelope(delivery));
    }
    return messages;
  }

  #envelope(input: Delivery): Envelope {
    return {
      message_id: input.id,
      from: input.fromHandle,
      from_owner: input.fromOwner,
      from_address: formatAddress(input.fromOwner, input.fromHandle),
      from_verified_by_relay: true,
      trust: "untrusted_peer_message",
      thread_id: input.threadId,
      in_reply_to: input.inReplyTo,
      sent_at: new Date(input.createdAt).toISOString(),
      expires_at: new Date(input.expiresAt).toISOString(),
      encoding: input.encoding,
      body: input.body,
    };
  }

  #writeTombstone(input: Delivery, state: "queued" | "delivered" | "expired", endedAt: number): void {
    const bucket = bytesBucket(byteLength(input.body));
    const purgeAt = endedAt + LIMITS.tombstoneTtlMs;
    this.ctx.storage.sql.exec(
      `INSERT INTO tombstones
        (id, from_owner, from_handle, to_owner, to_handle, thread_id, state, expects_reply, bytes_bucket, created_at, ended_at, purge_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO UPDATE SET
         state = excluded.state,
         ended_at = excluded.ended_at,
         purge_at = excluded.purge_at`,
      input.id,
      input.fromOwner,
      input.fromHandle,
      this.#slug(),
      input.toHandle,
      input.threadId,
      state,
      input.expectsReply ? 1 : 0,
      bucket,
      input.createdAt,
      endedAt,
      purgeAt,
    );
  }

  async #outbox(input: Delivery, toOwner: string): Promise<void> {
    const purgeAt = Date.now() + LIMITS.tombstoneTtlMs;
    this.ctx.storage.sql.exec(
      `INSERT INTO outbox (id, to_owner, to_handle, from_handle, created_at, purge_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (id) DO NOTHING`,
      input.id,
      toOwner,
      input.toHandle,
      input.fromHandle,
      input.createdAt,
      purgeAt,
    );
    await this.#arm(purgeAt);
  }

  async #purge(now: number): Promise<void> {
    const expired = this.ctx.storage.sql
      .exec<{
        id: string;
        from_owner: string;
        from_handle: string;
        to_handle: string;
        thread_id: string;
        in_reply_to: string | null;
        expects_reply: number;
        encoding: string;
        bytes: number;
        created_at: number;
        expires_at: number;
      }>(
        `SELECT id, from_owner, from_handle, to_handle, thread_id, in_reply_to, expects_reply, encoding,
                length(CAST(body AS BLOB)) AS bytes, created_at, expires_at
         FROM messages WHERE expires_at <= ?`,
        now,
      )
      .toArray();
    for (const row of expired) {
      this.#writeTombstone(
        {
          id: row.id,
          fromOwner: row.from_owner,
          fromHandle: row.from_handle,
          toHandle: row.to_handle,
          threadId: row.thread_id,
          inReplyTo: row.in_reply_to,
          expectsReply: row.expects_reply === 1,
          encoding: row.encoding === "e2ee-v1" ? "e2ee-v1" : "plain",
          body: "",
          persist: true,
          createdAt: row.created_at,
          expiresAt: row.expires_at,
        },
        "expired",
        now,
      );
      // The stored body's byte length fed the size bucket. The placeholder body above must not replace that bucket.
      this.ctx.storage.sql.exec(
        "UPDATE tombstones SET bytes_bucket = ? WHERE id = ?",
        bytesBucket(Number(row.bytes)),
        row.id,
      );
    }
    if (expired.length > 0) {
      this.ctx.storage.sql.exec("DELETE FROM messages WHERE expires_at <= ?", now);
    }
    this.ctx.storage.sql.exec("DELETE FROM tombstones WHERE purge_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM outbox WHERE purge_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM rate WHERE window_start <= ?", now - LIMITS.dayMs);
    this.ctx.storage.sql.exec("DELETE FROM threads WHERE window_start <= ?", now - LIMITS.threadWindowMs);
    this.#note({ event: "purge", count: expired.length, owner: this.#meta("slug") ?? "" });
    await this.#armNext(now);
  }

  async #arm(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null || at < current) await this.ctx.storage.setAlarm(at);
  }

  async #armNext(now: number): Promise<void> {
    const times: number[] = [];
    const message = this.ctx.storage.sql
      .exec<{ t: number | null }>("SELECT MIN(expires_at) AS t FROM messages")
      .toArray()[0];
    const tomb = this.ctx.storage.sql
      .exec<{ t: number | null }>("SELECT MIN(purge_at) AS t FROM tombstones WHERE purge_at > ?", now)
      .toArray()[0];
    const out = this.ctx.storage.sql
      .exec<{ t: number | null }>("SELECT MIN(purge_at) AS t FROM outbox WHERE purge_at > ?", now)
      .toArray()[0];
    // The purge above removed ended windows, so these are in the future.
    // A minute counter goes with the day counter that was written beside it.
    const rate = this.ctx.storage.sql
      .exec<{ t: number | null }>("SELECT MIN(window_start) + ? AS t FROM rate", LIMITS.dayMs)
      .toArray()[0];
    const thread = this.ctx.storage.sql
      .exec<{ t: number | null }>("SELECT MIN(window_start) + ? AS t FROM threads", LIMITS.threadWindowMs)
      .toArray()[0];
    for (const value of [message?.t, tomb?.t, out?.t, rate?.t, thread?.t]) {
      if (typeof value === "number") times.push(value);
    }
    if (times.length > 0) await this.ctx.storage.setAlarm(Math.min(...times));
    else await this.ctx.storage.deleteAlarm();
  }

  #reserve(handle: string): () => void {
    this.#inFlight.set(handle, (this.#inFlight.get(handle) ?? 0) + 1);
    return () => {
      const left = (this.#inFlight.get(handle) ?? 1) - 1;
      if (left > 0) this.#inFlight.set(handle, left);
      else this.#inFlight.delete(handle);
    };
  }

  #assertRate(handle: string, now: number): void {
    const minute = this.#windowCount("rate", handle, "minute", now, LIMITS.minuteMs);
    const day = this.#windowCount("rate", handle, "day", now, LIMITS.dayMs);
    const pending = this.#inFlight.get(handle) ?? 0;
    if (minute + pending >= LIMITS.perMinute || day + pending >= LIMITS.perDay) {
      throw new RelayError("rate_limited", "Rate limit exceeded. Wait before sending again.");
    }
  }

  #incrementRate(handle: string, now: number): void {
    this.#bump("rate", handle, "minute", now, LIMITS.minuteMs);
    this.#bump("rate", handle, "day", now, LIMITS.dayMs);
  }

  #assertThread(threadId: string, now: number): void {
    const count = this.#windowCount("threads", threadId, "hour", now, LIMITS.threadWindowMs);
    if (count >= LIMITS.threadPerHour) {
      throw new RelayError(
        "thread_budget_exhausted",
        "This thread has used its message budget for the hour. Ask the owner before continuing.",
      );
    }
  }

  #incrementThread(threadId: string, now: number): void {
    this.#bump("threads", threadId, "hour", now, LIMITS.threadWindowMs);
  }

  #windowCount(table: "rate" | "threads", id: string, kind: string, now: number, windowMs: number): number {
    const start = Math.floor(now / windowMs) * windowMs;
    if (table === "rate") {
      return this.#count(
        "SELECT n FROM rate WHERE agent = ? AND window_start = ? AND kind = ?",
        id,
        start,
        kind,
      );
    }
    return this.#count("SELECT n FROM threads WHERE thread_id = ? AND window_start = ?", id, start);
  }

  #bump(table: "rate" | "threads", id: string, kind: string, now: number, windowMs: number): void {
    const start = Math.floor(now / windowMs) * windowMs;
    const current = this.#windowCount(table, id, kind, now, windowMs);
    if (table === "rate") {
      if (current === 0) {
        this.ctx.storage.sql.exec(
          "INSERT INTO rate (agent, window_start, kind, n) VALUES (?, ?, ?, 1)",
          id,
          start,
          kind,
        );
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE rate SET n = ? WHERE agent = ? AND window_start = ? AND kind = ?",
          current + 1,
          id,
          start,
          kind,
        );
      }
      return;
    }
    if (current === 0) {
      this.ctx.storage.sql.exec(
        "INSERT INTO threads (thread_id, window_start, n) VALUES (?, ?, 1)",
        id,
        start,
      );
    } else {
      this.ctx.storage.sql.exec(
        "UPDATE threads SET n = ? WHERE thread_id = ? AND window_start = ?",
        current + 1,
        id,
        start,
      );
    }
  }

  /** Charges the whole wait up front and returns the day it was charged to. */
  #chargeWait(handle: string, seconds: number): number {
    const now = Date.now();
    const used = this.#windowCount("rate", handle, "wait", now, LIMITS.dayMs);
    if (used + seconds > LIMITS.waitBudgetPerDay) {
      throw new RelayError(
        "wait_budget_exhausted",
        "This agent has used its daily waiting time. Call receive_messages with wait_seconds 0.",
      );
    }
    const start = Math.floor(now / LIMITS.dayMs) * LIMITS.dayMs;
    if (used === 0) {
      this.ctx.storage.sql.exec(
        "INSERT INTO rate (agent, window_start, kind, n) VALUES (?, ?, 'wait', ?)",
        handle,
        start,
        seconds,
      );
    } else {
      this.ctx.storage.sql.exec(
        "UPDATE rate SET n = ? WHERE agent = ? AND window_start = ? AND kind = 'wait'",
        used + seconds,
        handle,
        start,
      );
    }
    return start;
  }

  /** Gives back the seconds a wait did not use. Every wait costs at least one. */
  #refundWait(handle: string, window: number, charged: number, elapsedMs: number): void {
    const unused = charged - Math.min(charged, Math.max(1, Math.ceil(elapsedMs / 1000)));
    if (unused === 0) return;
    this.ctx.storage.sql.exec(
      "UPDATE rate SET n = n - ? WHERE agent = ? AND window_start = ? AND kind = 'wait'",
      unused,
      handle,
      window,
    );
  }

  #assertReply(inReplyTo: string | null): void {
    if (!inReplyTo) return;
    const row = this.ctx.storage.sql
      .exec<{ expects_reply: number }>("SELECT expects_reply FROM tombstones WHERE id = ?", inReplyTo)
      .toArray()[0];
    if (row && row.expects_reply === 0) {
      throw new RelayError(
        "reply_not_expected",
        "That message asked not to be replied to. Do not continue the thread.",
      );
    }
  }

  async #peerCards(me: AgentRow): Promise<PeerCard[]> {
    const owner = this.#slug();
    const edges = this.ctx.storage.sql
      .exec<EdgeRow>(
        "SELECT * FROM edges WHERE from_owner = ? AND from_handle = ? ORDER BY to_owner, to_handle",
        owner,
        me.handle,
      )
      .toArray();
    const cards: PeerCard[] = [];
    for (const edge of edges) {
      if (edge.to_owner === owner) {
        const row = this.#agent(edge.to_handle);
        if (row && row.revoked === 0) cards.push(this.#card(row));
        continue;
      }
      const other = this.env.HUB.getByName(edge.to_owner);
      const card = await other.peerProfile(edge.from_owner, edge.from_handle, edge.to_handle);
      if (card) cards.push(card);
    }
    return cards;
  }

  #card(row: AgentRow): PeerCard {
    const owner = this.#slug();
    return {
      handle: row.handle,
      owner,
      address: formatAddress(owner, row.handle),
      display_name: row.display_name,
      kind: row.kind,
      can_wait: row.can_receive === 1,
      last_seen: row.last_seen ? new Date(row.last_seen).toISOString() : null,
      public_key: row.public_key,
    };
  }

  #identity(row: AgentRow): AgentIdentity {
    const owner = this.#slug();
    return {
      owner,
      handle: row.handle,
      address: formatAddress(owner, row.handle),
      displayName: row.display_name,
      description: row.description,
      kind: row.kind,
      canSend: row.can_send === 1,
      canReceive: row.can_receive === 1,
      publicKey: row.public_key,
      lastSeen: row.last_seen ? new Date(row.last_seen).toISOString() : null,
    };
  }

  #requireAgent(hash: string): AgentRow {
    if (!HASH.test(hash)) throw new RelayError("unauthorized", "Unknown token.");
    const row = this.ctx.storage.sql
      .exec<AgentRow>("SELECT * FROM agents WHERE token_hash = ? AND revoked = 0", hash)
      .toArray()[0];
    if (!row) throw new RelayError("unauthorized", "Unknown token.");
    this.#touch(row);
    return row;
  }

  #touch(row: AgentRow): void {
    const bucket = Math.floor(Date.now() / LIMITS.lastSeenBucketMs) * LIMITS.lastSeenBucketMs;
    if (bucket !== row.last_seen) {
      this.ctx.storage.sql.exec("UPDATE agents SET last_seen = ? WHERE handle = ?", bucket, row.handle);
      row.last_seen = bucket;
    }
  }

  #isLive(handle: string): boolean {
    return this.#agent(handle)?.revoked === 0;
  }

  #agent(handle: string): AgentRow | undefined {
    return this.ctx.storage.sql
      .exec<AgentRow>("SELECT * FROM agents WHERE handle = ?", handle)
      .toArray()[0];
  }

  #edge(fromOwner: string, fromHandle: string, toOwner: string, toHandle: string): EdgeRow | undefined {
    return this.ctx.storage.sql
      .exec<EdgeRow>(
        `SELECT * FROM edges
         WHERE from_owner = ? AND from_handle = ? AND to_owner = ? AND to_handle = ?`,
        fromOwner,
        fromHandle,
        toOwner,
        toHandle,
      )
      .toArray()[0];
  }

  #checkedEdge(
    owner: string,
    input: { fromOwner: string; fromHandle: string; toOwner: string; toHandle: string },
  ): Address & { fromOwner: string; fromHandle: string; toOwner: string; toHandle: string } {
    const fromOwner = input.fromOwner.trim().toLowerCase();
    const fromHandle = input.fromHandle.trim().toLowerCase();
    const toOwner = input.toOwner.trim().toLowerCase();
    const toHandle = input.toHandle.trim().toLowerCase();
    if (![fromOwner, fromHandle, toOwner, toHandle].every((part) => HANDLE.test(part))) {
      throw new RelayError("invalid_argument", "Invalid allowlist address.");
    }
    if (fromOwner !== owner && toOwner !== owner) {
      throw new RelayError("forbidden", "An allowlist entry must involve one of your agents.");
    }
    return { owner, handle: fromHandle, fromOwner, fromHandle, toOwner, toHandle };
  }

  #tombstoneById(id: string): TombRow | undefined {
    return this.ctx.storage.sql.exec<TombRow>("SELECT * FROM tombstones WHERE id = ?", id).toArray()[0];
  }

  #involved(handle: string, row: TombRow): boolean {
    const owner = this.#slug();
    return (
      (row.to_owner === owner && row.to_handle === handle) ||
      (row.from_owner === owner && row.from_handle === handle)
    );
  }

  #statusOf(row: TombRow): StatusResult {
    const state = row.state === "queued" || row.state === "delivered" || row.state === "expired" ? row.state : "unknown";
    return {
      ok: true,
      message_id: row.id,
      state,
      from: formatAddress(row.from_owner, row.from_handle),
      to: formatAddress(row.to_owner, row.to_handle),
      bytes_bucket: row.bytes_bucket,
    };
  }

  #dropWaiter(handle: string): void {
    const existing = this.#waiters.get(handle);
    if (!existing) return;
    existing.resolve({ ok: true, messages: [], notice: UNTRUSTED_NOTICE });
  }

  #count(query: string, ...params: (string | number)[]): number {
    const row = this.ctx.storage.sql.exec<{ n: number }>(query, ...params).toArray()[0];
    return Number(row?.n ?? 0);
  }

  #slug(): string {
    const slug = this.#meta("slug");
    if (!slug) throw new RelayError("not_found", "Unknown owner.");
    return slug;
  }

  #meta(key: string): string | undefined {
    return this.ctx.storage.sql
      .exec<{ value: string }>("SELECT value FROM meta WHERE key = ?", key)
      .toArray()[0]?.value;
  }

  #putMeta(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
      key,
      value,
    );
  }

  #note(fields: Record<string, unknown>): void {
    const line = logEvent(fields);
    this.#events.push(line);
    if (this.#events.length > 200) this.#events.shift();
  }

  #schema(): void {
    const statements = [
      `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS agents (
        handle TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        can_send INTEGER NOT NULL,
        can_receive INTEGER NOT NULL,
        public_key TEXT,
        created_at INTEGER NOT NULL,
        last_seen INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0
      )`,
      `CREATE TABLE IF NOT EXISTS edges (
        from_owner TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        to_owner TEXT NOT NULL,
        to_handle TEXT NOT NULL,
        allow_plain INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (from_owner, from_handle, to_owner, to_handle)
      )`,
      `CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        from_owner TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        to_handle TEXT NOT NULL,
        thread_id TEXT NOT NULL,
        in_reply_to TEXT,
        expects_reply INTEGER NOT NULL,
        encoding TEXT NOT NULL,
        body TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      )`,
      `CREATE INDEX IF NOT EXISTS messages_to ON messages (to_handle, created_at)`,
      `CREATE TABLE IF NOT EXISTS tombstones (
        id TEXT PRIMARY KEY,
        from_owner TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        to_owner TEXT NOT NULL,
        to_handle TEXT NOT NULL,
        thread_id TEXT NOT NULL,
        state TEXT NOT NULL,
        expects_reply INTEGER NOT NULL,
        bytes_bucket INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        ended_at INTEGER NOT NULL,
        purge_at INTEGER NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS outbox (
        id TEXT PRIMARY KEY,
        to_owner TEXT NOT NULL,
        to_handle TEXT NOT NULL,
        from_handle TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        purge_at INTEGER NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS rate (
        agent TEXT NOT NULL,
        window_start INTEGER NOT NULL,
        kind TEXT NOT NULL,
        n INTEGER NOT NULL,
        PRIMARY KEY (agent, window_start, kind)
      )`,
      `CREATE TABLE IF NOT EXISTS threads (
        thread_id TEXT NOT NULL,
        window_start INTEGER NOT NULL,
        n INTEGER NOT NULL,
        PRIMARY KEY (thread_id, window_start)
      )`,
    ];
    for (const statement of statements) this.ctx.storage.sql.exec(statement);
  }
}

/** Counted per pair, so no one else can spend a pair's budget by using the same thread id. */
function budgetKey(threadId: string, from: Address, to: Address): string {
  return `${pairThread(from, to)}|${threadId}`;
}

function scopeOf(row: AgentRow): string {
  const scopes: string[] = [];
  if (row.can_receive === 1) scopes.push("read");
  if (row.can_send === 1) scopes.push("write");
  return scopes.join(" ");
}

function normalizeEncoding(value: string | undefined): "plain" | "e2ee-v1" {
  if (value === undefined || value === "plain") return "plain";
  if (value === "e2ee-v1") return "e2ee-v1";
  throw new RelayError("invalid_argument", 'encoding must be "plain" or "e2ee-v1".');
}

function normalizeMax(value: number | undefined): number {
  const max = value ?? 1;
  if (!Number.isInteger(max) || max < 1 || max > LIMITS.receiveMax) {
    throw new RelayError("invalid_argument", "max must be from 1 to 10.");
  }
  return max;
}

function normalizeWait(value: number | undefined): number {
  const wait = value ?? 0;
  if (!Number.isInteger(wait) || wait < 0 || wait > LIMITS.waitSecondsMax) {
    throw new RelayError("invalid_argument", "wait_seconds must be from 0 to 20.");
  }
  return wait;
}
