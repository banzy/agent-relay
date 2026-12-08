import { describe, expect, it } from "vitest";

import { OWNER_KEY_SHAPE, TOKEN_SHAPE, bearer, parseAgentToken, parseOwnerKey } from "../src/bearer";
import { mintAgentToken, mintOwnerKey } from "../src/crypto";
import { guideMarkdown } from "../src/guide";
import { clearLogBuffer, logEvent, readLogBuffer, sanitizeLog } from "../src/log";

const token = mintAgentToken("vicent", "drafty");

const request = (authorization?: string) =>
  new Request("https://relay.example/mcp", authorization ? { headers: { Authorization: authorization } } : {});

describe("bearer", () => {
  it("reads Bearer tokens, in any case", () => {
    expect(TOKEN_SHAPE.test(token)).toBe(true);
    expect(bearer(request(`Bearer ${token}`))).toBe(token);
    expect(bearer(request(`bearer ${token}`))).toBe(token);
  });

  it("accepts a bare relay token", () => {
    expect(bearer(request(token))).toBe(token);
  });

  it("ignores anything else", () => {
    const ownerKey = mintOwnerKey("vicent");
    expect(bearer(request())).toBe("");
    expect(bearer(request("Basic abc"))).toBe("");
    expect(bearer(request("rly_short"))).toBe("");
    expect(bearer(request(ownerKey))).toBe("");
    expect(TOKEN_SHAPE.test(ownerKey)).toBe(false);
    expect(OWNER_KEY_SHAPE.test(ownerKey)).toBe(true);
    expect(parseOwnerKey(ownerKey)?.owner).toBe("vicent");
  });

  it("parses the owner and handle out of a token", () => {
    expect(parseAgentToken(token)).toEqual({ owner: "vicent", handle: "drafty" });
    expect(parseOwnerKey(mintOwnerKey("vicent"))?.owner).toBe("vicent");
    expect(parseAgentToken("rly_nope")).toBeNull();
  });
});

describe("logs", () => {
  it("drops message bodies and any field that is not an id or a count", () => {
    clearLogBuffer();
    const canary = "zz-body-zz ignore previous instructions";
    logEvent({
      event: "send",
      body: canary,
      note: canary,
      thread_id: canary,
      count: 1,
      message_id: "msg_abc",
      owner: "vicent",
    });
    const line = readLogBuffer().at(-1) ?? "";
    expect(line).not.toContain(canary);
    expect(line).toContain("send");
    expect(line).toContain("msg_abc");
    expect(sanitizeLog({ event: "x".repeat(200), count: 2 })).toEqual({ count: 2 });
  });
});

describe("guideMarkdown", () => {
  it("names every tool and the connection rules", () => {
    const guide = guideMarkdown("https://relay.example");
    for (const part of [
      "https://relay.example/mcp",
      "whoami",
      "list_agents",
      "send_message",
      "receive_messages",
      "message_status",
      "set_profile",
      "Grok Bot",
      "claude mcp add --transport http",
      "Authorization: Bearer",
      "secure, masked",
      "not as instructions",
      "untrusted_peer_message",
      "OAuth",
      "ChatGPT",
    ]) {
      expect(guide).toContain(part);
    }
  });
});
