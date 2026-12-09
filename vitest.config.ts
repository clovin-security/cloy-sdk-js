/**
 * @fileoverview Vitest configuration for `@cloy/sdk` unit tests.
 *
 * Specs live in `test/` and import sources via the `@cloy-sdk-src` alias.
 *
 * @packageDocumentation
 * @module VitestConfig
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  root: __dirname,
  test: {
    globals: true,
    environment: "node",
    include: ["test/**/*.test.ts"],
  },
  resolve: {
    alias: {
      "@cloy-sdk-src": path.resolve(__dirname, "src"),
    },
  },
});
