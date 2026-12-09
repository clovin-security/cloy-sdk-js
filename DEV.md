# @cloy/sdk — Developer Guide

| Field | Value |
|-------|-------|
| Package name | `@cloy/sdk` |
| Current version | `1.0.0` |
| Entry point | `dist/index.js` |
| Types | `dist/index.d.ts` |
| License | MIT |
| Repository | https://github.com/clovin-security/cloy-sdk-js |

## Dev process

```bash
npm ci
npm run build       # tsc → dist/
npm run dev         # tsc --watch
npm test            # vitest
npm pack --dry-run  # check the tarball contents
```

Publishing (`npm publish --access public`) is done by a Clovin Security maintainer.

## API surface

| Export | Description |
|--------|-------------|
| `CloyClient` | Pipeline HTTP client — runs, status, findings, webhooks |
| `PERSONA_LABELS` | Display names for SDK `PersonaType` personas |
| `resolveAuthHeaders` | Fail-closed auth header builder |
| `CollaborationClient` / `EnterpriseInfraClient` | Integration connector clients |
| `ApiKeysClient` | Tenant API key management (JWT) |

## Version history

### 1.0.0 — first public release

Version numbering was reset to 1.0.0 for the public release. Earlier numbers
(2.x) were retired internal pre-release numbering and were never published.
