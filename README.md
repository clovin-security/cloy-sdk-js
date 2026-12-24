# @cloy/sdk — Clovin Security SDK v2.0.2

[![npm](https://img.shields.io/npm/v/@cloy/sdk.svg)](https://www.npmjs.com/package/@cloy/sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

TypeScript client for the Clovin Security (CLOY) platform.

Source: <https://github.com/clovin-security/cloy-sdk-js>

## Installation

```bash
curl -fsSL https://api.clovinsec.com/sdk/install.sh | bash
# Windows PowerShell: iwr -useb https://api.clovinsec.com/sdk/install.ps1 | iex
```

Run it in your project folder. We do not publish this SDK on npm: install it only from the address above.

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

## Platform areas and API keys

`PlatformAreaClient` reaches areas with no dedicated client. A key may read posture and inventory and run scans,
assessments and workflows; people, billing, mailbox and response administration stays in the dashboard.

| Area | Key access | Calls allowed |
|---|---|---|
| `post_quantum`, `data_security`, `agent_assurance` | read | GET |
| `asvm`, `compliance`, `workflows` | run | GET, POST |
| `email_browser_security`, `soc_and_domains`, `org_and_billing` | dashboard only | none (`CloyNotSupportedError`) |

```ts
const asvm = new PlatformAreaClient("asvm", { apiKey: process.env.CLOY_API_KEY! });
await asvm.post("/asvm/scans", { target: "staging.example.com" });
```

Paths are relative to `/api/v1` and must stay inside the area's route prefixes (`apiKeyAccessTable()` lists them).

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

## Key rotation, warnings and retries

```ts
const cloy = new CloyClient({
  // Called before every request: rotate without rebuilding the client.
  keyProvider: () => currentKeyFromYourSecretStore(),
  onWarning: (w) => console.warn(`[cloy] ${w.kind}: ${w.message}`),
  maxRetries: 3,
  timeout: 30_000,
});

await cloy.startRun(
  { persona: "pentester", target: "https://example.com" },
  { idempotencyKey: "nightly-2026-12-09" },
);
```

- Keys are validated before any request: `cloy_live_*` and `cloy_test_*` platform keys, or a session/OAuth bearer token. Errors name the key
  family and never include the key; hooks and logs show masked values.
- Every request carries `X-Cloy-SDK-Name` and `X-Cloy-SDK-Version`. If the service signals a deprecation, a sunset date or a newer minimum
  SDK version, `onWarning` is called once per signal; requests never fail because of it.
- Calls that are safe to repeat are retried on 429 and 503 with jittered backoff, honoring `Retry-After`. A POST is retried only when you
  pass an `idempotencyKey`. `timeout` (or a per-call `timeoutMs`) applies to each attempt.

## Modules

- **`CloyClient`** — Pipeline API (`/api/v1/pipeline/*`)
- **`McpProtocolClient`** — MCP JSON-RPC with `cloy_mcp_*` tokens
- **`ExtensionsClient`** — IDE extension sessions
- **`IdentityAdminClient`** — agent lifecycle, lease, JWKS and identity-trust operations
- **`CollaborationClient`**, **`EnterpriseInfraClient`**, **`SiemClient`**, **`WebhooksClient`**, **`McpClient`**
- **`normalizePipelineRunRequest`**, **`resolveAuthHeaders`**, Express **`middleware`**

Documentation: <https://docs.clovinsec.com/sdk>

## Development

```bash
npm run build
npm run test
```

## License

MIT — Clovin Security
