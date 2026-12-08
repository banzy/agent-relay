/**
 * Relay credentials.
 *
 * Agent token: `rly_<owner>.<handle>.<secret>`
 * Owner key:   `own_<owner>.<secret>`
 *
 * The secret is 32 random bytes, base64url, without padding (43 characters).
 * Dots separate the parts because base64url itself contains `_` and `-`.
 * The owner slug is in the token so the Worker can route to that owner's hub
 * without a global table of every token hash.
 */

export const HANDLE = /^[a-z0-9][a-z0-9-]{1,30}$/;

export const TOKEN_SHAPE = /^rly_[a-z0-9][a-z0-9-]{1,30}\.[a-z0-9][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{43}$/;

export const OWNER_KEY_SHAPE = /^own_[a-z0-9][a-z0-9-]{1,30}\.[A-Za-z0-9_-]{43}$/;

export function parseAgentToken(token: string): { owner: string; handle: string } | null {
  if (!TOKEN_SHAPE.test(token)) return null;
  const [owner, handle] = token.slice("rly_".length).split(".");
  if (!owner || !handle || !HANDLE.test(owner) || !HANDLE.test(handle)) return null;
  return { owner, handle };
}

export function parseOwnerKey(token: string): { owner: string } | null {
  if (!OWNER_KEY_SHAPE.test(token)) return null;
  const owner = token.slice("own_".length).split(".")[0];
  if (!owner || !HANDLE.test(owner)) return null;
  return { owner };
}

/**
 * The token from `Authorization: Bearer rly_…`. A bare `rly_…` value is accepted
 * too: xAI's remote MCP `authorization` field may send the configured value as it is.
 */
export function bearer(request: Request): string {
  const header = (request.headers.get("Authorization") ?? "").trim();
  const match = /^Bearer\s+(\S+)$/i.exec(header);
  if (match?.[1]) return match[1];
  return TOKEN_SHAPE.test(header) ? header : "";
}

/** Owner key or platform admin key. The admin key has no fixed shape, so it needs the Bearer prefix. */
export function adminCredential(request: Request): string {
  const header = (request.headers.get("Authorization") ?? "").trim();
  const match = /^Bearer\s+(\S+)$/i.exec(header);
  if (match?.[1]) return match[1];
  return OWNER_KEY_SHAPE.test(header) ? header : "";
}
