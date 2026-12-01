import { availableParallelism } from "node:os";
import { resolve } from "node:path";
import { defineConfig } from "vitest/config";

const runInterop = process.env.FIPS_RUN_INTEROP === "1";
const maxThreads = Math.max(2, Math.min(6, availableParallelism()));

export default defineConfig({
  test: {
    pool: "threads",
    poolOptions: {
      threads: {
        maxThreads,
      },
    },
    isolate: false,
    include: ["packages/*/test/**/*.test.ts"],
    exclude: runInterop ? [] : ["packages/core/test/interop/**"],
    environment: "node",
  },
  resolve: {
    alias: {
      "@fips/core": resolve(__dirname, "packages/core/src/index.ts"),
    },
  },
});
