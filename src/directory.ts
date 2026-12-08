import { DurableObject } from "cloudflare:workers";

import { HANDLE } from "./bearer";
import { RelayError, fail, type Err } from "./relay-error";

/**
 * The only global object: a list of owner slugs.
 * It exists so an unauthenticated request cannot spawn an empty hub by guessing a name.
 * It stores slugs and creation times. No tokens, no messages, no allowlists.
 */
export class Directory extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(
        `CREATE TABLE IF NOT EXISTS owners (
          slug TEXT PRIMARY KEY,
          created_at INTEGER NOT NULL
        )`,
      );
    });
  }

  async add(slug: string): Promise<{ ok: true } | Err> {
    try {
      if (!HANDLE.test(slug)) throw new RelayError("invalid_argument", "Invalid owner slug.");
      const existing = this.ctx.storage.sql
        .exec<{ slug: string }>("SELECT slug FROM owners WHERE slug = ?", slug)
        .toArray();
      if (existing.length > 0) throw new RelayError("conflict", "Owner already exists.");
      this.ctx.storage.sql.exec("INSERT INTO owners (slug, created_at) VALUES (?, ?)", slug, Date.now());
      return { ok: true };
    } catch (error) {
      return fail(error);
    }
  }

  async has(slug: string): Promise<boolean> {
    if (!HANDLE.test(slug)) return false;
    return (
      this.ctx.storage.sql.exec<{ slug: string }>("SELECT slug FROM owners WHERE slug = ?", slug).toArray()
        .length > 0
    );
  }

  async remove(slug: string): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM owners WHERE slug = ?", slug);
  }

  async list(): Promise<string[]> {
    return this.ctx.storage.sql
      .exec<{ slug: string }>("SELECT slug FROM owners ORDER BY slug")
      .toArray()
      .map((row) => row.slug);
  }
}
