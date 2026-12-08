/** Bindings that are secrets or phase-2 placeholders, not wrangler vars. */
interface RelaySecrets {
  /** Platform admin secret. Set with `wrangler secret put` or `.dev.vars`. Absent fails closed. */
  ADMIN_KEY?: string;
  /** OAuth grants. Binding it turns on sign-in for claude.ai and ChatGPT. */
  OAUTH_KV?: KVNamespace;
  /** Set by the OAuth provider while it handles a request. */
  OAUTH_PROVIDER?: import("@cloudflare/workers-oauth-provider").OAuthHelpers;
}

// The Worker reads the global Env. Tests read `env` from cloudflare:workers, typed as Cloudflare.Env.
interface Env extends RelaySecrets {}

declare namespace Cloudflare {
  interface Env extends RelaySecrets {}
}
