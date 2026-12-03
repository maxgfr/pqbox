import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    // pqbox-paranoid key generation and SLH-DSA signing take seconds each in WebAssembly.
    testTimeout: 180_000,
  },
});
