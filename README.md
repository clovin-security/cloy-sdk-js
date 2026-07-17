# @cloy/sdk — Clovin Security SDK v2.0.0

Shared TypeScript client for all Cloy plugins and integrations.

## Installation

```bash
npm install @cloy/sdk
# Monorepo: "file:../../../sdk/sdk-js"
```

## Quick start

```ts
import { CloyClient } from "@cloy/sdk";

const cloy = new CloyClient({
  apiKey: process.env.CLOY_API_KEY!,
  baseUrl: "https://api.clovinsec.com",
});

const result = await cloy.runAndWait({
  persona: "pentester",
  target: "https://example.com",
  scanType: "quick_scan",
});

console.log(`Findings: ${result.summary.total}`);
```

## MCP (Cursor / Claude)

```ts
import { McpProtocolClient } from "@cloy/sdk";

const mcp = new McpProtocolClient({ mcpToken: process.env.CLOY_MCP_TOKEN! });
await mcp.initialize();
const tools = await mcp.listTools();
```

## Modules

- **`CloyClient`** — Pipeline API (`/api/v1/pipeline/*`)
- **`McpProtocolClient`** — MCP JSON-RPC with `cloy_mcp_*` tokens
- **`ExtensionsClient`** — IDE extension sessions
- **`CollaborationClient`**, **`SiemClient`**, **`WebhooksClient`**, **`McpClient`**
- **`normalizePipelineRunRequest`**, **`resolveAuthHeaders`**, Express **`middleware`**

See [CONNECTIONS.md](../CONNECTIONS.md) for the full credential and webhook matrix.

Full reference: [TypeScript SDK Guide](../docs/TYPESCRIPT-SDK.md)

## Development

```bash
npm run build
npm run test
```

## License

MIT — Clovin Security
