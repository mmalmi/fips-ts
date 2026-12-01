import { availableParallelism } from "node:os";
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
    include: ["test/**/*.test.ts"],
    exclude: runInterop ? [] : ["test/interop/**"],
    environment: "node",
  },
});
