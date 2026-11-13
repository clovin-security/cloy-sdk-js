/**
 * @fileoverview Vitest configuration for `@cloy/sdk` unit tests.
 *
 * Specs live in the test hub (`cloy-backend-tests/frontend-tests/sdk/`) and
 * import sources via the `@cloy-sdk-src` alias. Runner deps stay in this
 * package so `npm test` works from `plugin-zone/cloy-sdk-js`.
 *
 * @packageDocumentation
 * @module VitestConfig
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const hubFrontendTests = path.resolve(
  __dirname,
  "../../cloy-backend-tests/frontend-tests",
);

export default defineConfig({
  root: hubFrontendTests,
  test: {
    globals: true,
    environment: "node",
    include: ["sdk/**/*.test.ts"],
  },
  resolve: {
    alias: {
      "@cloy-sdk-src": path.resolve(__dirname, "src"),
      // The test hub's node_modules/vitest is a symlink to the frontend's vitest (a different major); keep specs on the runner's own copy.
      vitest: path.resolve(__dirname, "node_modules/vitest"),
    },
  },
});
