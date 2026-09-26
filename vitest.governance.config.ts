import { defineConfig } from "vitest/config";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const sdkJsSrc = path.resolve(__dirname, "src");
const testsDir = path.resolve(
  __dirname,
  "../../cloy-backend-tests/frontend-tests/sdk",
);

export default defineConfig({
  test: {
    include: [`${testsDir}/governanceWiring.test.ts`],
    environment: "node",
  },
  resolve: {
    alias: {
      "@cloy-sdk-src": sdkJsSrc,
    },
  },
});
