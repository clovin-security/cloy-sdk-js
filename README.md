# @cloy/sdk — Clovin Security SDK v2.0.1

Shared TypeScript client for all Cloy plugins and integrations.

**SSOT location:** `CLOVIN/CLOY/plugin-zone/cloy-sdk-js`  
(Legacy umbrella `plugin-zone/cloy-sdk/` was removed — do not recreate it.)

## Installation

```bash
npm install @cloy/sdk
# Monorepo (from cloy-plugins/integrations/*/*/):
#   "@cloy/sdk": "file:../../../../cloy-sdk-js"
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

## Identity administration

```ts
import { IdentityAdminClient } from "@cloy/sdk";

const identity = new IdentityAdminClient({
  apiKey: process.env.CLOY_API_KEY!,
  baseUrl: "https://api.clovinsec.com",
});

const agents = await identity.listAgents();
const leases = await identity.listLeases();
const lease = await identity.inspectLease("opaque-lease-id-from-secure-store");

// Immediate credential revocation; call only after an operator decision.
await identity.revokeLease(lease.lease.leaseId!);
```

The client uses the tenant from the authenticated credential; it does not
accept a tenant ID override. Lease handles are sensitive and should not be
logged or inserted into model prompts.

## MCP (Cursor / Claude)

```ts
import { McpProtocolClient } from "@cloy/sdk";

const mcp = new McpProtocolClient({ mcpToken: process.env.CLOY_MCP_TOKEN! });
await mcp.initialize();
const tools = await mcp.listTools();
```

## Which credential goes where

REST clients take a user JWT or a platform API key (`cloy_live_*`, `cloy_test_*`). They throw on a `cloy_mcp_*` token
(only `McpProtocolClient` uses it) and on a `cloy_ext_*` token (extension WebSocket only). `ApiKeysClient`,
`McpTokensClient` and `McpSessionClient` take a user JWT only. `ProxyClient` takes an extension token or a user JWT.

## Modules

- **`CloyClient`** — Pipeline API (`/api/v1/pipeline/*`)
- **`McpProtocolClient`** — MCP JSON-RPC with `cloy_mcp_*` tokens
- **`ExtensionsClient`** — IDE extension sessions
- **`IdentityAdminClient`** — agent lifecycle, lease, JWKS and identity-trust operations
- **`CollaborationClient`**, **`EnterpriseInfraClient`**, **`SiemClient`**, **`WebhooksClient`**, **`McpClient`**
- **`normalizePipelineRunRequest`**, **`resolveAuthHeaders`**, Express **`middleware`**

See [SDK-CONNECTIONS.md](../../../00-A-DOCS/MODULES/APP/PLUGINS/SDK-CONNECTIONS.md) for the credential and webhook matrix.

Full reference: [TYPESCRIPT-SDK.md](../../../00-A-DOCS/MODULES/APP/PLUGINS/TYPESCRIPT-SDK.md)

## Development

```bash
npm run build
npm run test
```

## License

MIT — Clovin Security
