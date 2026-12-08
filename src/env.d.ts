/** Bindings that are secrets or phase-2 placeholders, not wrangler vars. */
interface Env {
  /** Platform admin secret. Set with `wrangler secret put` or `.dev.vars`. Absent fails closed. */
  ADMIN_KEY?: string;
  /** Phase 2 only. OAuth grants. Not bound in the MVP. */
  OAUTH_KV?: KVNamespace;
}
