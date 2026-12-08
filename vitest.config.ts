import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        // Only oauth.test.ts passes this on as OAUTH_KV; everything else runs with OAuth off.
        kvNamespaces: ["TEST_OAUTH_KV"],
        bindings: {
          ADMIN_KEY: "test-admin-key-ok",
          MCP_PUBLIC_URL: "http://localhost:8787",
        },
      },
    }),
  ],
  test: {
    testTimeout: 60_000,
    hookTimeout: 60_000,
  },
});
