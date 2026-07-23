/**
 * @fileoverview Vitest configuration for `@cloy/sdk` unit tests.
 *
 * Responsibilities: node test environment and include glob for
 * `src/__tests__` unit specs. Boundaries: test runner only — not
 * consumed by the published package.
 *
 * @packageDocumentation
 * @module VitestConfig
 */

import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    environment: "node",
    include: ["src/__tests__/**/*.test.ts"],
  },
});
