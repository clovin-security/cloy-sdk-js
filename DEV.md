# @cloy/sdk — Developer Guide

> **Type:** Shared NPM Library | **Status:** Built (local SSOT) | **Publisher:** Clovin Security  
> **Package path:** `CLOVIN/CLOY/plugin-zone/cloy-sdk-js` (not the removed umbrella `cloy-sdk/`)

---

## Identity

| Field | Value |
|-------|-------|
| Package name | `@cloy/sdk` |
| Current version | `2.0.1` |
| Entry point | `dist/index.js` |
| Types | `dist/index.d.ts` |
| License | MIT |
| Used by | `cloy-plugins` integrations, browser extension, IDE clients |

---

## Dev Process

### Install

```bash
cd CLOVIN/CLOY/plugin-zone/cloy-sdk-js
npm ci
```

### Build

```bash
npm run build       # tsc → dist/
npm run dev         # tsc --watch
```

### Test

```bash
npm test            # vitest via cloy-backend-tests hub config
```

### Publish to npm (when ready)

```bash
npm login           # login as clovin-security org member
npm publish --access public
```

> Until published, consumers use `"@cloy/sdk": "file:../../../../cloy-sdk-js"` from
> `cloy-plugins/integrations/*/*/`. After publish, pin `"@cloy/sdk": "^2.0.1"`.

---

## API Surface

| Export | Description |
|--------|-------------|
| `CloyClient` | Pipeline HTTP client — runs, status, findings, webhooks |
| `PERSONA_LABELS` | Display names for SDK `PersonaType` personas |
| `resolveAuthHeaders` | Fail-closed auth header builder |
| `CollaborationClient` / `EnterpriseInfraClient` | Integration connector clients |
| `ApiKeysClient` | Tenant API key management (JWT) |

---

## Version History

### [2.0.1] — current

- Rebuilt and republished packet (`releases/sdk`, `.sdk-packet-dist`); no API change

### [2.0.0]

- Platform key prefixes (`cloy_live_*` / `cloy_test_*`) + MCP / extension clients
- Typed API errors, SSE wait with logged polling continuation
- Sibling SSOT: `plugin-zone/cloy-sdk-python`

### [1.0.0] — 2026-03-14

- Initial release: `CloyClient` with API key auth
