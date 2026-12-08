/** Bindings that are secrets or phase-2 placeholders, not wrangler vars. */
interface RelaySecrets {
  /** Platform admin secret. Set with `wrangler secret put` or `.dev.vars`. Absent fails closed. */
  ADMIN_KEY?: string;
  /** Phase 2 only. OAuth grants. Not bound in the MVP. */
  OAUTH_KV?: KVNamespace;
}

// The Worker reads the global Env. Tests read `env` from cloudflare:workers, typed as Cloudflare.Env.
interface Env extends RelaySecrets {}

declare namespace Cloudflare {
  interface Env extends RelaySecrets {}
}
