import { OAuthError, type OAuthProvider } from "@cloudflare/workers-oauth-provider";

/**
 * Phase 2 slot. The MVP does not mount this provider: claude.ai and ChatGPT need
 * a consent page and a KV namespace, and the owner asked for bearer tokens first.
 *
 * Once OAUTH_KV is bound and a provider is built from `oauthProviderOptions`, index.ts can
 * fall through to it for requests that are not `rly_…` bearer tokens. Grant props are the agent the
 * owner picked on the consent page. A refresh checks the hub and drops the grant
 * if that agent was revoked — the same idea as Draften's `checkGrantOnRefresh`.
 */

export interface GrantProps {
  ownerId: string;
  agentId: string;
  scope: string;
}

export const SCOPES_SUPPORTED = ["read", "write", "offline_access"] as const;

export function oauthConfigured(env: Env): boolean {
  return Boolean(env.OAUTH_KV);
}

export function oauthProviderOptions(env: Env) {
  const base = env.MCP_PUBLIC_URL.replace(/\/$/, "");
  return {
    apiRoute: "/mcp",
    authorizeEndpoint: "/authorize",
    tokenEndpoint: "/oauth/token",
    clientRegistrationEndpoint: "/oauth/register",
    clientIdMetadataDocumentEnabled: true,
    scopesSupported: [...SCOPES_SUPPORTED],
    requiredScopes: ["read"],
    resourceMetadata: { resource: `${base}/mcp`, authorization_servers: [base] },
    // Advertise refresh tokens. Claude requests offline_access when it is listed.
    refreshTokenTTL: undefined as number | undefined,
  };
}

/** Wired to tokenExchangeCallback in phase 2. Revoked agents cannot refresh. */
export async function checkGrantOnRefresh(env: Env, grantType: string, props: GrantProps | undefined): Promise<void> {
  if (grantType !== "refresh_token") return;
  if (!props?.ownerId || !props.agentId) {
    throw new OAuthError("invalid_grant", { description: "This grant has no agent." });
  }
  const alive = await env.HUB.getByName(props.ownerId).agentActive(props.agentId);
  if (!alive) {
    throw new OAuthError("invalid_grant", { description: "That agent has been revoked." });
  }
}

/**
 * Constructed only once OAUTH_KV exists. The consent page (passphrase, agent picker)
 * replaces `defaultHandler`. Kept unmounted so a missing KV binding cannot break the MVP.
 */
export type OAuthSlot = OAuthProvider<Env>;
